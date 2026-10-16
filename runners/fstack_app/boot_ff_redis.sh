#!/bin/bash
cd /home/sungwoo/f-stack/app/redis-6.2.6/src
export LD_LIBRARY_PATH=/home/sungwoo/fstack-dpdk-install/lib/x86_64-linux-gnu:/usr/local/lib/x86_64-linux-gnu:$LD_LIBRARY_PATH
timeout 25 ./redis-server /home/sungwoo/ff_redis.conf --conf /home/sungwoo/ff_redis.ini --proc-type=primary --proc-id=0 > /home/sungwoo/ff_redis_boot.log 2>&1
echo "redis exit=$?" >> /home/sungwoo/ff_redis_boot.log
touch /home/sungwoo/.ff_boot_done
