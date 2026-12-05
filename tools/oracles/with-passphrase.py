# Runs a command that reads its passphrase from the terminal: answers every "passphrase" prompt with the last argument.
# usage: with-passphrase.py COMMAND ARGS... PASSPHRASE
import pty,os,sys
def run(argv, pw):
    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(argv[0], argv)
    out=b''
    while True:
        try:
            d=os.read(fd,1024)
        except OSError: break
        if not d: break
        out+=d
        if b'passphrase' in d.lower():
            os.write(fd,(pw+'\n').encode())
    os.waitpid(pid,0)
    return out
print(run(sys.argv[1:-1], sys.argv[-1])[-120:])
