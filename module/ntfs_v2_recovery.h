/* SPDX-License-Identifier: GPL-3.0-or-later
 * Reconcile interrupted, disjoint, offline relocations only. Never replay
 * or reset a Windows journal. Never treat a dirty flag as proof that an
 * unreferenced cluster is safe to release. */
typedef struct {
    uint64_t lcn;
    uint32_t key,link;
} CopyCandidate;
typedef struct {
    MountedNtfs *v;
    uint32_t *head,mask,left;
    CopyCandidate *items;
    uint8_t *data,*other;
    int journal_checked;
} CopyAudit;

static int read_cluster(CopyAudit *a,uint64_t lcn,uint8_t *dst)
{
    const NtfsVolume *disk=&a->v->media;
    if(lcn>=disk->total_clusters)return IFS_FS_CORRUPT;
    const IfsFsHostRuntimeV2 *host=&a->v->reader_host;
    if(host->cancelled&&host->cancelled(host->context))return IFS_FS_BUSY;
    return ifs_fs_host_read_bytes_v2(host,lcn*disk->cluster_size,dst,disk->cluster_size);
}
/* Bucket selection only. Every candidate must also compare byte for byte
 * with a different, actively referenced DATA or INDEX_ALLOCATION cluster. */
static uint32_t bucket_key(const uint8_t *p,unsigned n)
{
    uint32_t k=0;
    for(unsigned i=0;i<n;i+=16)k=k*65599u+ntfs_u32(p,i);
    return k;
}
static int match_copy(CopyAudit *a)
{
    const uint32_t size=a->v->media.cluster_size;
    uint32_t key=bucket_key(a->data,size),*link=&a->head[key&a->mask];
    while(*link){
        CopyCandidate *c=a->items+(*link-1);
        if(c->key==key){
            int rc=read_cluster(a,c->lcn,a->other);if(rc)return rc;
            if(!memcmp(a->data,a->other,size)){
                *link=c->link;a->left--;break;
            }
        }
        link=&c->link;
    }
    return IFS_FS_OK;
}
static int empty_log(CopyAudit *a,const NtfsAttribute *stream)
{
    const unsigned size=a->v->media.cluster_size;
    if(!stream->nonresident||stream->flags||stream->lowest_vcn||
       stream->data_size<65536||stream->data_size>NTFS_SUBSET_MEMORY_LIMIT||
       stream->initialized_size!=stream->data_size||stream->allocated_size!=stream->data_size||
       stream->data_size%size||ntfs_run_clusters(&stream->runs)!=stream->data_size/size)
        return IFS_FS_UNSUPPORTED;
    memset(a->other,255,size);
    for(size_t i=0;i<stream->runs.count;i++){
        NtfsRun r=stream->runs.items[i];
        if(r.sparse)return IFS_FS_UNSUPPORTED;
        for(uint64_t j=0;j<r.length;j++){
            int rc=read_cluster(a,r.lcn+j,a->data);if(rc)return rc;
            if(memcmp(a->data,a->other,size))return IFS_FS_UNSUPPORTED;
        }
    }
    a->journal_checked=1;return IFS_FS_OK;
}
static int check_copies(void *ctx,uint64_t number,const uint8_t *fixed,uint32_t length)
{
    CopyAudit *a=ctx;
    if(number!=2&&number<NTFS_FIRST_USER_RECORD)return IFS_FS_OK;
    const uint32_t size=a->v->media.cluster_size;
    if(ntfs_u64(fixed,32u))return IFS_FS_UNSUPPORTED;
    NtfsAttributeVec attrs={0};char *error=NULL;
    int rc=ntfs_parse_attributes(fixed,length,&attrs,&error)?IFS_FS_CORRUPT:IFS_FS_OK;
    for(size_t i=0;!rc&&i<attrs.count;i++){
        NtfsAttribute *s=attrs.items+i;
        if(s->type==NTFS_ATTR_ATTRIBUTE_LIST||s->type==0xc0u){rc=IFS_FS_UNSUPPORTED;break;}
        if(s->type!=NTFS_ATTR_DATA&&s->type!=NTFS_ATTR_INDEX_ALLOCATION)continue;
        if(number==2){
            if(s->type!=NTFS_ATTR_DATA||fixed[s->offset+9]||a->journal_checked)
                rc=IFS_FS_UNSUPPORTED;
            else rc=empty_log(a,s);
            continue;
        }
        if(s->flags||s->lowest_vcn){rc=IFS_FS_UNSUPPORTED;break;}
        if(!a->left)continue;
        if(!s->nonresident){
            if(s->type!=NTFS_ATTR_DATA||fixed[s->offset+9])continue;
            unsigned n=ntfs_u32(fixed,s->offset+16),at=ntfs_u16(fixed,s->offset+20);
            if(at<24||at>s->length||n>s->length-at){rc=IFS_FS_CORRUPT;break;}
            if(!n||n>size)continue;
            memset(a->data,0,size);memcpy(a->data,fixed+s->offset+at,n);
            rc=match_copy(a);continue;
        }
        if(s->initialized_size>s->data_size||s->data_size>s->allocated_size||
           ntfs_run_clusters(&s->runs)*size!=s->allocated_size){rc=IFS_FS_CORRUPT;break;}
        for(size_t j=0;j<s->runs.count&&!rc&&a->left;j++){
            NtfsRun r=s->runs.items[j];
            if(r.sparse){rc=IFS_FS_UNSUPPORTED;break;}
            for(uint64_t k=0;k<r.length&&!rc&&a->left;k++){
                rc=read_cluster(a,r.lcn+k,a->data);
                if(!rc)rc=match_copy(a);
            }
        }
    }
    free(error);ntfs_attributes_free(&attrs);return rc;
}
static int compare_mirror(MountedNtfs *v)
{
    const NtfsVolume *disk=&v->media;
    uint64_t start=disk->mftmirr_lcn*disk->cluster_size;
    if(disk->mftmirr_lcn>=disk->total_clusters||disk->record_size>65536u||
       disk->record_size>disk->volume_bytes/4||start>disk->volume_bytes-4ull*disk->record_size)
        return IFS_FS_CORRUPT;
    uint8_t *buf=malloc(2u*disk->record_size);
    if(!buf)return IFS_FS_NO_MEMORY;
    int rc=IFS_FS_OK;char *error=NULL;
    for(unsigned i=0;i<4&&!rc;i++){
        uint64_t off=(uint64_t)i*disk->record_size;
        if(ntfs_read_stream(disk,&v->layout.mft_runs,off,buf,disk->record_size,&error))
            rc=IFS_FS_IO_ERROR;
        if(!rc)rc=ifs_fs_host_read_bytes_v2(&v->reader_host,start+off,
            buf+disk->record_size,disk->record_size);
        if(!rc&&memcmp(buf,buf+disk->record_size,disk->record_size))rc=IFS_FS_CORRUPT;
    }
    free(buf);free(error);return rc;
}
/* No journal or private marker is added to the disk. Reconciling the
 * allocation map is allowed only if the COMPLETE surplus is accounted
 * for by byte-identical copies of clusters in live streams. */
static int audit_relocation(MountedNtfs *v,uint8_t **owners,uint64_t *count)
{
    *owners=NULL;*count=0;
    const NtfsVolume *d=&v->media;
    if(!v->layout.volume_dirty||!v->layout.bitmap||!d->total_clusters||
       d->cluster_size<512||d->cluster_size>65536||d->cluster_size%16||
       v->layout.bitmap_bytes<(d->total_clusters+7)/8||
       d->total_clusters>UINT64_C(16777216)||v->layout.mft_data_size>(UINT64_C(256)<<20))
        return IFS_FS_UNSUPPORTED;
    int rc=compare_mirror(v);if(rc)return rc;
    char name[768];IfsFsEntryV2 entry={.structure_bytes=sizeof(entry),.name=name,
        .name_capacity=sizeof(name)};
    rc=ntfs_ro_stat_v2(v->reader,"/hiberfil.sys",&entry);
    if(rc!=IFS_FS_NOT_FOUND)return rc?rc:IFS_FS_ACCESS;
    uint8_t *claimed=malloc(v->layout.bitmap_bytes);if(!claimed)return IFS_FS_NO_MEMORY;
    memset(claimed,0,v->layout.bitmap_bytes);
    NtfsV2Planner audit={v,NULL,NULL,claimed,UINT64_MAX,0};
    rc=ntfs_ro_visit_records_v2(v->reader,planner_record,&audit);
    CopyAudit a={.v=v};
    if(rc)goto done;
    for(uint64_t b=0;b<d->total_clusters;b++){
        if(!ntfs_bitmap_bit(&v->layout,b)||bitmap_get(claimed,b))continue;
        if(++a.left>262144u){rc=IFS_FS_UNSUPPORTED;goto done;}
    }
    /* A dirty volume without redundant reservations might be an ordinary
     * interrupted writer. Never clear that flag or guess at its cause. */
    if(!a.left){rc=IFS_FS_UNSUPPORTED;goto done;}
    uint32_t buckets=1;
    while(buckets<a.left*2)buckets*=2;
    a.items=malloc(sizeof(*a.items)*a.left);
    a.head=malloc(buckets*sizeof(*a.head));a.mask=buckets-1;
    a.data=malloc(2u*d->cluster_size);
    if(!a.items||!a.head||!a.data){rc=IFS_FS_NO_MEMORY;goto done;}
    memset(a.head,0,buckets*sizeof(*a.head));a.other=a.data+d->cluster_size;
    uint32_t n=0;
    for(uint64_t b=0;b<d->total_clusters;b++){
        if(!ntfs_bitmap_bit(&v->layout,b)||bitmap_get(claimed,b))continue;
        rc=read_cluster(&a,b,a.data);if(rc)goto done;
        uint32_t key=bucket_key(a.data,d->cluster_size),i=key&a.mask;
        a.items[n]=(CopyCandidate){b,key,a.head[i]};a.head[i]=++n;
    }
    rc=ntfs_ro_visit_records_v2(v->reader,check_copies,&a);
    if(!rc&&(!a.journal_checked||a.left))rc=IFS_FS_UNSUPPORTED;
    if(!rc){*owners=claimed;claimed=NULL;*count=n;}
done:
    free(a.head);free(a.data);free(a.items);free(claimed);return rc;
}
static int admit_recovery(MountedNtfs *v)
{
    v->recovery=1;
    int rc=open_snapshot(v);
    if(!rc){
        uint8_t *claims=NULL;uint64_t redundant=0;
        rc=audit_relocation(v,&claims,&redundant);
        free(claims);
    }
    return rc;
}
static int reconcile_ntfs(MountedNtfs *v,uint64_t *repaired)
{
    if(!v)return IFS_FS_INVALID;
    if(v->host.capabilities&IFS_FS_HOST_READ_ONLY)return IFS_FS_ACCESS;
    if(v->fault||v->writer||v->plan)return IFS_FS_BUSY;
    if(!v->recovery)return validate_ownership(v);
    /* The caller may have delayed recovery. Reload and validate the
     * entire snapshot again before the first write. */
    close_snapshot(v);
    int rc=open_snapshot(v);
    if(rc){v->fault=1;return rc;}
    uint8_t *claims=NULL;uint64_t redundant=0;
    rc=audit_relocation(v,&claims,&redundant);
    if(rc)return rc;
    NtfsVolume disk=v->media;disk.host=&v->host;
    for(uint64_t b=0;b<disk.total_clusters;b++)
        if(!bitmap_get(claims,b))ntfs_bitmap_set(&v->layout,b,false);
    free(claims);
    if(v->host.cancelled&&v->host.cancelled(v->host.context))return IFS_FS_BUSY;
    char *error=NULL;
    rc=sync_bitmap(v,&disk,&error);
    if(!rc&&ntfs_set_volume_dirty(&disk,&v->layout,false,&error))rc=IFS_FS_IO_ERROR;
    free(error);
    if(!rc){
        close_snapshot(v);v->recovery=0;
        rc=open_snapshot(v);
        if(!rc)rc=validate_ownership(v);
        if(!rc)rc=compare_mirror(v);
    }
    if(rc)v->fault=1;
    else *repaired=redundant;
    return rc;
}
static int relocation_recover(void *handle,uint32_t flags,uint64_t *repaired)
{
    if(!repaired)return IFS_FS_INVALID;
    *repaired=0;
    if(flags)return IFS_FS_UNSUPPORTED;
    if(!enter_operation())return IFS_FS_BUSY;
    return leave_operation(reconcile_ntfs(find_volume(handle),repaired));
}
