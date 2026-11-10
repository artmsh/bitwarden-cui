#!/bin/zsh
# Re-capture the public chain used by the src/trust.zig tests; then set the
# dates in fixtures.zig from the printed validity of certificate 0.
set -euo pipefail
cd ${0:A:h}
tmp=$(mktemp -d)
print | openssl s_client -showcerts -servername example.com -connect example.com:443 2>/dev/null |
  awk -v d=$tmp '/BEGIN CERT/{n++; f=sprintf("%s/%d.pem", d, n-1)} /BEGIN CERT/,/END CERT/{print > f}'
rm -f example-com-*.der
for f in $tmp/*.pem; do
  i=${f:t:r}
  openssl x509 -in $f -outform der -out example-com-$i.der
  print -- "example-com-$i.der: $(openssl x509 -in $f -noout -subject -enddate | tr '\n' ' ')"
done
rm -r $tmp
