#!/usr/bin/env bash
# Prints the path of a mongod taken out of an image of MongoDB, which runs on any
# Linux: bash goichi-mongo/tests/server.sh <image> <empty folder>
set -euo pipefail
dir=$(cd "$2" && pwd)
id=$(docker create "$1")
docker export "$id" | tar -x -C "$dir" --wildcards 'usr/lib/x86_64-linux-gnu/*.so*' 'usr/bin/mongod'
docker rm "$id" >/dev/null
cat >"$dir/mongod" <<END
#!/bin/sh
exec "$dir"/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 --library-path "$dir/usr/lib/x86_64-linux-gnu" "$dir/usr/bin/mongod" "\$@"
END
chmod +x "$dir/mongod"
echo "$dir/mongod"
