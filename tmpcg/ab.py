import json,sys,glob,re
for f in sorted(glob.glob('out/r*.json')):
    r,v=re.search(r'r(\d+)-(.+)\.json',f).groups()
    for h in json.load(open(f))['http']:
        print('ROW',sys.argv[1],r,v,h['framework'],h['scenario'],round(h['server_cpu_us_per_req'],3),h['p99_ms'],h['p50_ms'],round(h['rps']),h['errors']+h['non_ok'])
