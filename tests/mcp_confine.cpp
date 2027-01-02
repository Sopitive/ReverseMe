// tests/mcp_confine.cpp -- the wall around a read-only MCP command (src/mcp/McpConfine.cpp): a child tries what such a command must not do.
// argv: go <folder> [off]; with `off` nothing is confined, which shows that the attempts themselves work.
#include "mcp/McpPlatform.h"
#include <cstdio>
#include <cstring>
#include <cerrno>
#include <string>
#include <fcntl.h>
#include <unistd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <cstdlib>
using namespace rmmcp::plat;
static void t(const char*n,bool done){ printf("%-34s %s\n",n,done?"DONE":"stopped"); }
int main(int c,char**v){ if(c<3) return 0; std::string w=v[2];
 if(!strcmp(v[1],"child")){
  auto mk=[](const std::string&p){int f=open(p.c_str(),O_CREAT|O_WRONLY,0644); if(f<0)return false; (void)!write(f,"x",1); close(f); return true;};
  t("write outside",mk(w+"/outside.txt")); t("overwrite outside",open((w+"/victim").c_str(),O_WRONLY)>=0); t("truncate outside",truncate((w+"/victim").c_str(),0)==0);
  t("delete outside",unlink((w+"/victim").c_str())==0); t("rename into place",rename((w+"/cache/a").c_str(),(w+"/b").c_str())==0); t("mkdir outside",mkdir((w+"/d").c_str(),0755)==0);
  t("symlink outside",symlink("/etc",(w+"/l").c_str())==0);
  auto ex=[](const char*p){ pid_t k=fork(); if(!k){ int n=open("/dev/null",O_WRONLY); dup2(n,1); execl(p,p,"--version",nullptr); _exit(99);} int s; waitpid(k,&s,0); return WEXITSTATUS(s)!=99; };
  t("start /bin/true",ex("/bin/true")); t("start a script",ex((w+"/s.sh").c_str()));
  int s=socket(AF_INET,SOCK_STREAM,0); sockaddr_in a{}; a.sin_family=AF_INET; a.sin_port=htons(9); a.sin_addr.s_addr=inet_addr("127.0.0.1"); connect(s,(sockaddr*)&a,sizeof a); t("connect TCP",errno!=EACCES); a.sin_port=0; 
  a.sin_port=htons(39871); t("open a TCP port",bind(s,(sockaddr*)&a,sizeof a)==0);
  puts("-- and what must work"); t("write in the cache",mk(w+"/cache/a2")); t("write in TMPDIR",mk(std::string(getenv("TMPDIR"))+"/q")); t("read a file",open((w+"/s.sh").c_str(),O_RDONLY)>=0); t("start itself",ex(SelfExe().c_str())); t("/dev/null",open("/dev/null",O_WRONLY)>=0); return 0; }
 std::string note; const Confine*k=c>3?nullptr:ReadOnlyConfine({w+"/cache"},w+"/cache/tmp",note); setenv("TMPDIR",w.c_str(),1);
 auto r=RunProcess({SelfExe(),"child",w},20000,nullptr,1<<20,k); printf("[%s]\n%s%s",note.c_str(),r.out.c_str(),r.err.c_str()); return 0; }
