# cg.py <outdir> <label=binary=framework>... : instructions a request, every pair of version and scenario at once
import re,socket,subprocess,sys,time,signal,os
from concurrent.futures import ThreadPoolExecutor
P={'static':b'GET /ping HTTP/1.1\r\nHost: x\r\n\r\n','param':b'GET /user/4242 HTTP/1.1\r\nHost: x\r\n\r\n',
'params3':b'GET /user/4242/posts/77/comments/9 HTTP/1.1\r\nHost: x\r\n\r\n','json':b'GET /json HTTP/1.1\r\nHost: x\r\n\r\n'}
b=b'{"name":"Somchai Jaidee","email":"somchai@example.com","age":37}'
P['post']=b'POST /echo HTTP/1.1\r\nHost: x\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n'%len(b)+b
def run(binary,fw,req,n,port,out):
    p=subprocess.Popen(['valgrind','--tool=callgrind','--callgrind-out-file='+out,binary,'-framework',fw,'-addr',f'127.0.0.1:{port}','-threads','1'],stderr=subprocess.PIPE,text=True)
    while True:
        try: s=socket.create_connection(('127.0.0.1',port)); break
        except OSError: time.sleep(.2)
    s.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1); f=s.makefile('rb')
    for _ in range(n):
        s.sendall(req); assert f.readline().startswith(b'HTTP/1.1 200'); size=0
        while (l:=f.readline())!=b'\r\n':
            k,v=l.split(b':',1)
            if k.lower()==b'content-length': size=int(v)
        f.read(size)
    p.send_signal(signal.SIGINT); time.sleep(.3)
    if p.poll() is None: p.send_signal(signal.SIGTERM)
    return int(re.search(r'Collected : (\d+)',p.communicate()[1])[1])
d=sys.argv[1]; os.makedirs(d,exist_ok=True); port=18100; jobs={}
with ThreadPoolExecutor(12) as ex:
    for v in sys.argv[2:]:
        l,binary,fw=v.split('=')
        for name,req in P.items():
            jobs[l,name]=[ex.submit(run,binary,fw,req,n,port+i,f'{d}/{l}.{name}.{n}') for i,n in enumerate((500,5500))]; port+=2
for v in sys.argv[2:]:
    l=v.split('=')[0]; print(l,' '.join(f'{n} {(jobs[l,n][1].result()-jobs[l,n][0].result())/5000:.0f}' for n in P),flush=True)
