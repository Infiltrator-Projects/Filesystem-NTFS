/* SPDX-License-Identifier: GPL-3.0-or-later
 * Exclusive offline relocation of ordinary NTFS streams. The source
 * remains allocated through the durable MFT switch and byte comparison.
 * On any publication failure leave NTFS dirty and stop using the mount.
 * Explicit recovery requires a complete on-disk ownership and copy audit.
 */
static void put_length(uint8_t *p,uint32_t n)
{
    ntfs_put_u16(p,0,(uint16_t)n);
    ntfs_put_u16(p,2,(uint16_t)(n>>16));
}

static int validate_ownership(MountedNtfs *v)
{
    const size_t bytes=v->layout.bitmap_bytes;
    if(!bytes || !v->layout.bitmap)return IFS_FS_CORRUPT;
    uint8_t *claimed=v->host.allocate(v->host.context,bytes);
    if(!claimed)return IFS_FS_NO_MEMORY;
    memset(claimed,0,bytes);
    /* No possible record has this ID. The census still validates every
     * live attribute and checks all runs against the native $Bitmap. */
    NtfsV2Planner audit={v,NULL,NULL,claimed,UINT64_MAX,0};
    int rc=ntfs_ro_visit_records_v2(v->reader,planner_record,&audit);
    v->host.release(v->host.context,claimed);
    return rc;
}

static int relocation_check(void *handle,uint32_t flags,uint64_t *errors)
{
    if(!errors)return IFS_FS_INVALID;
    *errors=0;
    if(flags)return IFS_FS_UNSUPPORTED;
    if(!enter_operation())return IFS_FS_BUSY;
    MountedNtfs *v=find_volume(handle);
    int rc=!v?IFS_FS_INVALID:v->writer?IFS_FS_BUSY:ensure_reader(v);
    if(rc==IFS_FS_OK)rc=validate_ownership(v);
    if(rc==IFS_FS_CORRUPT)*errors=1;
    return leave_operation(rc);
}

static int match_attribute(const NtfsV2Placement *e,const uint8_t *fixed,
                           uint32_t size,NtfsAttributeVec *attrs,
                           const NtfsAttribute **out,char **error)
{
    *out=NULL;
    if(ntfs_parse_attributes(fixed,size,attrs,error))return IFS_FS_CORRUPT;
    for(size_t i=0;i<attrs->count;++i) {
        NtfsAttribute *a=&attrs->items[i];
        if(ntfs_u16(fixed,a->offset+14u)!=e->instance)continue;
        if(*out || a->type!=e->attribute_type)return IFS_FS_CORRUPT;
        *out=a;
    }
    return *out?IFS_FS_OK:IFS_FS_CORRUPT;
}

static int stream_copy(const NtfsVolume *disk,const NtfsV2Placement *e,
                       const NtfsAttribute *a,const uint8_t *fixed,
                       uint8_t *buffer,int compare,char **error)
{
    const uint32_t unit=disk->cluster_size;
    const uint32_t window=128u*1024u;
    if(!unit || unit>window || e->clusters>UINT64_MAX/unit)return IFS_FS_UNSUPPORTED;
    NtfsRun run={e->first,e->clusters,false};
    NtfsRunVec dest={&run,1,1};
    uint64_t bytes=e->clusters*unit;
    if(e->resident_bytes) {
        if(a->nonresident || e->resident_bytes>bytes ||
           ntfs_u32(fixed,a->offset+16u)!=e->resident_bytes)return IFS_FS_CORRUPT;
        uint32_t offset=ntfs_u16(fixed,a->offset+20u);
        if(offset<24u || offset>a->length || e->resident_bytes>a->length-offset)
            return IFS_FS_CORRUPT;
        memset(buffer,0,unit);
        memcpy(buffer,fixed+a->offset+offset,e->resident_bytes);
    } else if(!a->nonresident || a->allocated_size!=bytes || a->lowest_vcn ||
              a->flags || ntfs_run_clusters(&a->runs)!=e->clusters)return IFS_FS_UNSUPPORTED;
    for(uint64_t at=0;at<bytes;) {
        const size_t n=bytes-at<window?(size_t)(bytes-at):window;
        if(!e->resident_bytes && ntfs_read_stream(disk,&a->runs,at,buffer,n,error))
            return IFS_FS_IO_ERROR;
        if(compare) {
            if(ntfs_read_stream(disk,&dest,at,buffer+window,n,error) ||
               memcmp(buffer,buffer+window,n))return IFS_FS_IO_ERROR;
        } else if(ntfs_write_stream(disk,&dest,at,buffer,n,error))return IFS_FS_IO_ERROR;
        at+=n;
    }
    return IFS_FS_OK;
}

static int patch_mapping(const NtfsVolume *disk,const NtfsV2Placement *e,
                         const NtfsAttribute *a,uint8_t *fixed,char **error)
{
    uint8_t *attr=fixed+a->offset;
    uint32_t length=a->length,offset=a->run_offset;
    if(e->resident_bytes) {
        const uint32_t used=ntfs_u32(fixed,24);
        length=88u;offset=64u;
        if(used>disk->record_size || a->offset>used || a->length>used-a->offset ||
           (uint64_t)used-a->length+length>disk->record_size ||
           attr[9] || a->flags || a->type!=NTFS_ATTR_DATA)return IFS_FS_UNSUPPORTED;
        memmove(attr+length,attr+a->length,used-a->offset-a->length);
        if(a->length>length)memset(fixed+used-a->length+length,0,a->length-length);
        put_length(fixed+24,used-a->length+length);
        put_length(attr+4,length);attr[8]=1;
        ntfs_put_u16(attr,10,64u);
        memset(attr+16,0,length-16u);
        ntfs_put_u16(attr,32,64u);
        ntfs_put_u64(attr,40,disk->cluster_size);
        ntfs_put_u64(attr,48,e->resident_bytes);
        ntfs_put_u64(attr,56,e->resident_bytes);
    }
    if(offset<64u || offset>=length)return IFS_FS_CORRUPT;
    size_t encoded=0;
    memset(attr+offset,0,length-offset);
    if(ntfs_encode_single_run(e->first,e->clusters,attr+offset,length-offset,&encoded,error))
        return IFS_FS_UNSUPPORTED;
    return IFS_FS_OK;
}

/* Each stage finds attributes by their unique instance number. A previous
 * resident conversion in the same record can have shifted the offsets. */
enum relocation_phase { COPY_DATA, CHECK_DATA, SWITCH_RECORD, CHECK_RECORD };

static int process_entry(MountedNtfs *v,NtfsVolume *disk,const NtfsV2Placement *e,
                         enum relocation_phase phase,uint8_t *buffer,char **error)
{
    uint8_t *raw=NULL,*fixed=NULL,*other=NULL,*decoded=NULL;
    NtfsAttributeVec attrs={0};
    const NtfsAttribute *a=NULL;
    int rc=IFS_FS_IO_ERROR;
    if(ntfs_read_record(disk,&v->layout.mft_runs,e->record,&raw,&fixed,error))goto done;
    rc=match_attribute(e,fixed,disk->record_size,&attrs,&a,error);
    if(rc!=IFS_FS_OK)goto done;
    if(phase==CHECK_RECORD) {
        uint64_t next=e->first;
        if(!a->nonresident){rc=IFS_FS_CORRUPT;goto done;}
        for(size_t j=0;j<a->runs.count;++j) {
            const NtfsRun *r=&a->runs.items[j];
            if(r->sparse || r->lcn!=next || r->length>disk->total_clusters-next) {
                rc=IFS_FS_CORRUPT;goto done;
            }
            next+=r->length;
        }
        if(next-e->first!=e->clusters){rc=IFS_FS_CORRUPT;goto done;}
        for(uint64_t k=0;k<e->clusters+e->reserve;++k)
            if((ntfs_bitmap_bit(&v->layout,e->first+k)!=0)!=(k<e->clusters)){
                rc=IFS_FS_CORRUPT;break;
            }
        goto done;
    }
    if(phase!=SWITCH_RECORD) {
        rc=stream_copy(disk,e,a,fixed,buffer,phase==CHECK_DATA,error);
        goto done;
    }
    rc=patch_mapping(disk,e,a,fixed,error);
    if(rc!=IFS_FS_OK)goto done;
    if(ntfs_prepare_fixups(fixed,disk->record_size,disk->bytes_per_sector,raw,error) ||
       ntfs_write_record(disk,&v->layout.mft_runs,e->record,raw,error) ||
       ntfs_sync_volume(disk) ||
       ntfs_read_record(disk,&v->layout.mft_runs,e->record,&other,&decoded,error) ||
       memcmp(raw,other,disk->record_size)){rc=IFS_FS_IO_ERROR;goto done;}
    /* The old allocation is released in memory only. Persist these
     * releases after all affected FILE records have been synced. */
    for(size_t j=0;j<a->runs.count;++j) {
        const NtfsRun *run=&a->runs.items[j];
        for(uint64_t k=0;k<run->length;++k)ntfs_bitmap_set(&v->layout,run->lcn+k,false);
    }
done:
    ntfs_attributes_free(&attrs);
    free(raw);free(fixed);free(other);free(decoded);
    return rc;
}

static int sync_bitmap(MountedNtfs *v,NtfsVolume *disk,char **error)
{
    uint8_t *check=malloc(v->layout.bitmap_bytes);
    if(!check)return IFS_FS_NO_MEMORY;
    int failed=ntfs_write_bitmap(disk,&v->layout,error) || ntfs_sync_volume(disk) ||
        ntfs_read_stream(disk,&v->layout.bitmap_runs,0,check,v->layout.bitmap_bytes,error) ||
        memcmp(check,v->layout.bitmap,v->layout.bitmap_bytes);
    free(check);
    return failed?IFS_FS_IO_ERROR:IFS_FS_OK;
}

static int execute_impl(MountedNtfs *v,NtfsV2Plan *plan,uint64_t *moved)
{
    if((v->host.capabilities&IFS_FS_HOST_READ_ONLY) ||
       !(v->host.capabilities&IFS_FS_HOST_EXCLUSIVE) ||
       !(v->host.capabilities&IFS_FS_HOST_DURABLE) ||
       !v->host.write_at || !v->host.flush)return IFS_FS_ACCESS;
    if(v->fault || v->writer || plan->executed)return IFS_FS_BUSY;
    int rc=validate_ownership(v);
    if(rc!=IFS_FS_OK)return rc;
    uint64_t bytes=0;
    NtfsVolume disk=v->media;disk.host=&v->host;
    for(size_t i=0;i<plan->count;++i) {
        const NtfsV2Placement *e=&plan->items[i];
        if(!e->relocate)continue;
        if(e->record<NTFS_FIRST_USER_RECORD || !e->clusters ||
           e->first>=disk.total_clusters || e->clusters>disk.total_clusters-e->first ||
           e->reserve>disk.total_clusters-e->first-e->clusters ||
           e->clusters>(UINT64_MAX-bytes)/disk.cluster_size)return IFS_FS_CORRUPT;
        for(uint64_t j=0;j<e->clusters+e->reserve;++j)
            if(ntfs_bitmap_bit(&v->layout,e->first+j))return IFS_FS_BUSY;
        bytes+=e->clusters*disk.cluster_size;
    }
    if(!bytes){plan->executed=1;return IFS_FS_OK;}
    uint8_t *buffer=malloc(2u*128u*1024u);
    if(!buffer)return IFS_FS_NO_MEMORY;
    plan->executed=-1;
    char *error=NULL;
    int publishing=0;
    for(int phase=COPY_DATA;phase<=CHECK_DATA && !rc;++phase) {
        for(size_t i=0;i<plan->count && !rc;++i)
            if(plan->items[i].relocate)
                rc=process_entry(v,&disk,&plan->items[i],phase,buffer,&error);
        if(!rc && phase==COPY_DATA && ntfs_sync_volume(&disk))rc=IFS_FS_IO_ERROR;
    }
    if(rc)goto done;
    if(v->host.cancelled && v->host.cancelled(v->host.context)){rc=IFS_FS_BUSY;goto done;}
    publishing=1;
    for(size_t i=0;i<plan->count;++i) {
        const NtfsV2Placement *e=&plan->items[i];
        if(e->relocate)for(uint64_t j=0;j<e->clusters;++j)
            ntfs_bitmap_set(&v->layout,e->first+j,true);
    }
    uint8_t *check=malloc(v->layout.bitmap_bytes);
    if(!check){rc=IFS_FS_NO_MEMORY;goto done;}
    if(ntfs_stage_relocation(&disk,&v->layout,&error) ||
       ntfs_read_stream(&disk,&v->layout.bitmap_runs,0,check,v->layout.bitmap_bytes,&error) ||
       memcmp(check,v->layout.bitmap,v->layout.bitmap_bytes))rc=IFS_FS_IO_ERROR;
    free(check);
    for(size_t i=0;i<plan->count && !rc;++i)
        if(plan->items[i].relocate)
            rc=process_entry(v,&disk,&plan->items[i],SWITCH_RECORD,buffer,&error);
    if(!rc)rc=sync_bitmap(v,&disk,&error);
    for(size_t i=0;i<plan->count && !rc;++i)
        rc=process_entry(v,&disk,&plan->items[i],CHECK_RECORD,NULL,&error);
    if(!rc && ntfs_set_volume_dirty(&disk,&v->layout,false,&error))rc=IFS_FS_IO_ERROR;
    if(!rc) {
        close_snapshot(v);
        rc=open_snapshot(v);
        if(!rc)rc=validate_ownership(v);
    }
    if(!rc){*moved=bytes;plan->executed=1;}
done:
    free(buffer);free(error);
    if(rc && publishing)v->fault=1;
    return rc;
}

static int relocation_execute(void *handle,void *token,uint64_t *moved)
{
    if(!moved)return IFS_FS_INVALID;
    *moved=0;
    if(!enter_operation())return IFS_FS_BUSY;
    MountedNtfs *v=find_volume(handle);
    int rc=IFS_FS_INVALID;
    if(v && v->plan && token && (uintptr_t)token==v->plan_token)
        rc=execute_impl(v,v->plan,moved);
    return leave_operation(rc);
}

static int relocation_verify(void *handle,void *token)
{
    if(!enter_operation())return IFS_FS_BUSY;
    MountedNtfs *v=find_volume(handle);
    if(!v || !v->plan || !token || (uintptr_t)token!=v->plan_token ||
       v->plan->executed!=1 || v->fault)return leave_operation(IFS_FS_INVALID);
    char *error=NULL;
    int rc=validate_ownership(v);
    for(size_t i=0;i<v->plan->count && !rc;++i)
        rc=process_entry(v,&v->media,&v->plan->items[i],CHECK_RECORD,NULL,&error);
    free(error);
    return leave_operation(rc);
}
