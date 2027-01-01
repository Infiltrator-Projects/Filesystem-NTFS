// SPDX-License-Identifier: GPL-3.0-or-later
#include "mixed-streams.hpp"
#include "posix-names.hpp"
#include "large-sparse.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==3||argc==4);
    Driver driver(argv[1],"ntfs");
    if(argc==3){
        posix_names(driver,1,512,argv[2]);
        large_sparse(driver,1,512,"virtual.img");
        return 0;
    }
    mixed_streams(driver,std::atoi(argv[2]),std::atoi(argv[3]),true,"mixed");
}
