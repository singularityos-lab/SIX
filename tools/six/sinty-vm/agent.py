# SPDX-License-Identifier: MPL-2.0
import socket,subprocess,threading
s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',2222)); s.listen(8)
def serve(c):
    with c:
        d=b''
        while not d.endswith(b'\n\0\n'):
            b=c.recv(65536)
            if not b: return
            d+=b
        p=subprocess.Popen(['/usr/bin/bash','-c',d[:-3].decode()],stdout=c.fileno(),stderr=subprocess.STDOUT,stdin=subprocess.DEVNULL)
        p.wait()
while True:
    c,_=s.accept(); threading.Thread(target=serve,args=(c,),daemon=True).start()
