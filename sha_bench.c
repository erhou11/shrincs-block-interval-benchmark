#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <time.h>
#include "sha256.h"
static double now_s(void){struct timespec ts;clock_gettime(CLOCK_MONOTONIC,&ts);return ts.tv_sec+ts.tv_nsec*1e-9;}
int main(void){
  static uint8_t buf[1<<20];
  for(size_t i=0;i<sizeof buf;i++) buf[i]=(uint8_t)i;
  uint8_t out[32];
  int n=200;
  double t0=now_s();
  for(int i=0;i<n;i++){shrincs_sha256(out,buf,sizeof buf); }
  double el=now_s()-t0;
  double mib=(double)n*(double)sizeof buf/(1024.0*1024.0);
  printf("MBps %.1f  cycles_per_byte(2600MHz) %.2f\n", mib/el, el*2.6e9/((double)n*sizeof buf));
  return 0;
}
