#!/bin/sh

set -eu

until docker exec ftp-client true 2>/dev/null; do sleep 1; done

docker exec -i ftp-client sh -s << 'EOF'
set -eu

FTP_URL=ftp://username:password@ftp-server/

while IFS='|' read -r name text; do
    [ -n "$name" ] || continue
    echo "$text" > "/tmp/$name"
    curl -v --disable-epsv -T "/tmp/$name" "$FTP_URL" || true # upload file (client -> server)
    curl -v --disable-epsv -o "/tmp/dl_$name" "$FTP_URL$name" || true # download file (server -> client)
    sleep 1
done << 'LIST'
hi.txt|hi
file1.txt|file1
file2.txt|file2
file3.txt|file3
file4.txt|file4
file5.txt|file5
bye.txt|bye
LIST
EOF
