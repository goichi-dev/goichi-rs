import re
s=open('../bench/rust/src/main.rs',encoding='utf-8').read()
a=s.index('mod actix_app {'); b=s.index('struct Args {'); s=s[:a]+s[b:]
a=s.index('    if args.framework == "actix"'); b=s.index('    let laravel ='); s=s[:a]+s[b:]
s=re.sub(r'    let laravel = .*\n','',s)
a=s.index('        if laravel {'); b=s.index('        let listener = tokio::net'); s=s[:a]+s[b:]
open('slim.rs','w',encoding='utf-8',newline='').write(s)
