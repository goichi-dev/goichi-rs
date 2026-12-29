#!/usr/bin/env bash
# Prints the path of a redis-server taken out of an Alpine image of Redis, which runs on
# any Linux: bash goichi-redis/tests/server.sh <image> <empty folder>
set -euo pipefail
dir=$(cd "$2" && pwd)
id=$(docker create "$1")
docker export "$id" | tar -x -C "$dir" lib usr/lib usr/local/bin
docker rm "$id" >/dev/null
cat >"$dir/redis-server" <<END
#!/bin/sh
exec "$dir"/lib/ld-musl-x86_64.so.1 --library-path "$dir/lib:$dir/usr/lib" "$dir/usr/local/bin/redis-server" "\$@"
END
chmod +x "$dir/redis-server"
echo "$dir/redis-server"
