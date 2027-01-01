// SPDX-License-Identifier: GPL-3.0-or-later
#include "mixed-streams.hpp"
int main(int argc,char**argv){
    REQUIRE(argc==4);
    Driver driver(argv[1],"ntfs");
    mixed_streams(driver,std::atoi(argv[2]),std::atoi(argv[3]),true,"mixed");
}
