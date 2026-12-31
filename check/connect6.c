#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <arpa/inet.h>
#include <sys/socket.h>
#include <netinet/in.h>
int main(int c,char**v){ for(int nb=0;nb<2;nb++) for(int i=1;i<c;i++){ int s=socket(AF_INET6,SOCK_STREAM,0); if(nb)fcntl(s,F_SETFL,O_NONBLOCK);
 struct sockaddr_in6 a; memset(&a,0,sizeof a); a.sin6_len=sizeof a; a.sin6_family=AF_INET6; a.sin6_port=htons(443); inet_pton(AF_INET6,v[i],&a.sin6_addr);
 errno=0; int r=connect(s,(void*)&a,sizeof a); int e=errno; int so=-1; socklen_t l=sizeof so; if(nb&&r<0&&e==EINPROGRESS){struct pollfd p={s,POLLOUT,0};poll(&p,1,3000);}
 getsockopt(s,SOL_SOCKET,SO_ERROR,&so,&l); struct sockaddr_in6 q; l=sizeof q; errno=0; int gp=getpeername(s,(void*)&q,&l); int ge=errno; errno=0; ssize_t w=write(s,"x",1); int we=errno;
 printf("%s %s: connect=%d (%s) SO_ERROR=%d getpeername=%d (%s) write=%zd (%s)\n",nb?"nonblock":"block",v[i],r,strerror(e),so,gp,strerror(ge),w,strerror(we)); close(s);} }
