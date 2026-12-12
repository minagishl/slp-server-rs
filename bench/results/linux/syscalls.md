| scenario        | target         | datagrams processed | total syscalls | recv (recvfrom/recvmmsg) | send (sendto/sendmmsg) | epoll_wait | futex | total / datagram |
| --------------- | -------------- | ------------------: | -------------: | -----------------------: | ---------------------: | ---------: | ----: | ---------------: |
| unicast-small   | rust-baseline  |               41614 |         159923 |                    41619 |                  41616 |      73546 |   412 |             3.84 |
| unicast-small   | rust-optimized |               48006 |          95187 |                    31201 |                  31200 |      32280 |   136 |             1.98 |
| broadcast-small | rust-baseline  |                6008 |          69099 |                    11302 |                  42010 |      15208 |   111 |            11.50 |
| broadcast-small | rust-optimized |                6008 |          24390 |                     5957 |                   5957 |      12005 |   100 |             4.06 |
| burst           | rust-baseline  |               42873 |         135642 |                    42879 |                  42875 |      46771 |   325 |             3.16 |
| burst           | rust-optimized |              122944 |          19847 |                     7646 |                   3948 |       7790 |    92 |             0.16 |
