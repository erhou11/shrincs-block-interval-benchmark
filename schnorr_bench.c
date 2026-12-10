#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include "secp256k1.h"
#include "secp256k1_schnorrsig.h"
#include "secp256k1_extrakeys.h"

static double now_s(void){struct timespec ts;clock_gettime(CLOCK_MONOTONIC,&ts);return ts.tv_sec+ts.tv_nsec*1e-9;}

int main(int argc,char**argv){
  int iters = argc>1?atoi(argv[1]):20000;
  secp256k1_context*ctx=secp256k1_context_create(SECP256K1_CONTEXT_SIGN|SECP256K1_CONTEXT_VERIFY);
  unsigned char sk[32], aux[32], msg[32];
  for(int i=0;i<32;i++){sk[i]=(unsigned char)(i+1);aux[i]=(unsigned char)(i*7+3);msg[i]=(unsigned char)(i*13+5);}
  secp256k1_keypair kp; secp256k1_xonly_pubkey xpk; unsigned char pk32[32];
  if(!secp256k1_keypair_create(ctx,&kp,sk)){printf("keypair fail\n");return 1;}
  if(!secp256k1_keypair_xonly_pub(ctx,&xpk,NULL,&kp)){printf("xonly fail\n");return 1;}
  if(!secp256k1_xonly_pubkey_serialize(ctx,pk32,&xpk)){printf("ser fail\n");return 1;}
  unsigned char sig[64];
  if(!secp256k1_schnorrsig_sign32(ctx,sig,msg,&kp,aux)){printf("sign fail\n");return 1;}
  if(!secp256k1_schnorrsig_verify(ctx,sig,msg,32,&xpk)){printf("selftest verify fail\n");return 1;}
  /* warmup */
  for(int i=0;i<1000;i++) (void)secp256k1_schnorrsig_verify(ctx,sig,msg,32,&xpk);
  /* batch of 200 per timing loop to reduce clock overhead */
  int batch=200, loops=iters/batch; if(loops<1) loops=1;
  double *per=malloc(sizeof(double)*loops);
  int ok=0;
  for(int l=0;l<loops;l++){
    double t0=now_s();
    for(int i=0;i<batch;i++) ok += secp256k1_schnorrsig_verify(ctx,sig,msg,32,&xpk)?1:0;
    double t1=now_s();
    per[l]=(t1-t0)/batch;
  }
  /* sort for median */
  for(int i=0;i<loops;i++)for(int j=i+1;j<loops;j++) if(per[j]<per[i]){double t=per[i];per[i]=per[j];per[j]=t;}
  double sum=0; for(int i=0;i<loops;i++) sum+=per[i];
  printf("impl libsecp256k1\n");
  printf("schnorr_verify_samples %d batch %d ok %d\n",loops,batch,ok);
  printf("schnorr_verify_mean_us %.4f\n",sum/loops*1e6);
  printf("schnorr_verify_median_us %.4f\n",per[loops/2]*1e6);
  printf("schnorr_verify_min_us %.4f\n",per[0]*1e6);
  printf("schnorr_verify_max_us %.4f\n",per[loops-1]*1e6);
  return 0;
}
