# PWN1 - tic-tac-no

Binary là 1 chương trình tic-tac-to cơ bản cho phép người dùng tương tác và đấu với bot, nếu thắng thì chương trình sẽ cho người chơi flag.

### Checksec

```bash 
pwndbg> checksec
File:     /home/huhu/lactf-archive/2026/pwn/tic-tac-no/chall
Arch:     amd64
RELRO:      Partial RELRO
Stack:      No canary found
NX:         NX enabled
PIE:        PIE enabled
Stripped:   No
pwndbg>
```

### Reversing

Flow của chương trình cũng dễ hiểu, mình sẽ đánh với bot tictacto và CHỈ KHI thắng thì mới có flag:

```c

int __fastcall main(int argc, const char **argv, const char **envp)
{
  char s[264]; // [rsp+0h] [rbp-120h] BYREF
  FILE *stream; // [rsp+108h] [rbp-18h]
  char v6; // [rsp+117h] [rbp-9h]
  int i; // [rsp+118h] [rbp-8h]
  char v8; // [rsp+11Fh] [rbp-1h]

  setbuf(stdout, nullptr);
  v8 = 32;  //v8 là biến check
  v6 = 32;
  printf("You want the flag? You'll have to beat me first!");
  for ( i = 0; i <= 8; ++i )
    board[i] = 32;
  do
  {
    if ( v8 != 32 )
      break;
    if ( !(unsigned int)checkFreeSpaces() )
      break;
    printBoard();
    playerMove();
    v8 = checkWin();
    if ( v8 != 32 )
      break;
    if ( !(unsigned int)checkFreeSpaces() )
      break;
    unbeatableComputerMove();
    v8 = checkWin();
    if ( v8 != 32 )
      break;
  }
  while ( (unsigned int)checkFreeSpaces() );
  printBoard();
  if ( v8 == player )
  {
    puts("How's this possible? Well, I guess I'll have to give you the flag now.");
    stream = fopen("flag.txt", "r");
    fgets(s, 256, stream);
    s[strcspn(s, "\n")] = 0;
    puts(s);
  }
  else
  {
    puts("Nice try, but I'm still unbeatable.");
  }
  return 0;
}

```

Khi mình rev từng hàm thì mình có thấy hàm playerMove() có bug là OOB, khi mà chương trình không check số âm, nên ta có thể truy cập tới vùng nhớ mà đáng ra không nên được phép truy cập:

```c
__int64 playerMove()
{
  __int64 result; // rax
  int column; // [rsp+4h] [rbp-Ch] BYREF
  int row; // [rsp+8h] [rbp-8h] BYREF
  int index; // [rsp+Ch] [rbp-4h]

  while ( 1 )
  {
    printf("Enter row #(1-3): ");
    __isoc99_scanf("%d", &row);
    printf("Enter column #(1-3): ");
    __isoc99_scanf("%d", &column);
    index = 3 * (row - 1) + column - 1;
    if ( (unsigned int)index > 8 || board[index] == 32 )
      break;
    puts("Invalid move.");
  }
  result = index;
  board[index] = player;
  return result;
}
```

Vậy là nếu ta đổi char của computer thành 'x' thay vì 'o', ta sẽ chiến thắng, ta thấy là byte của computer cách board là 0x68 - 0x51 = 0x17 tức là 23 byte, vậy là ta chỉ cần truy cập ngược 23 byte, tức là -22 thì sẽ solve được challenge

```
.data:0000000000004051 computer        db 4Fh                  ; DATA XREF: minimax+21↑r
.data:0000000000004051                                         ; minimax+AA↑r ...
.data:0000000000004051 _data           ends
.data:0000000000004051
LOAD:0000000000004052 ; ===========================================================================
LOAD:0000000000004052
LOAD:0000000000004052 ; Segment type: Pure data
LOAD:0000000000004052 ; Segment permissions: Read/Write
LOAD:0000000000004052 LOAD            segment mempage public 'DATA' use64
LOAD:0000000000004052                 assume cs:LOAD
LOAD:0000000000004052                 ;org 4052h
LOAD:0000000000004052                 public _edata
LOAD:0000000000004052 _edata          db    ? ;               ; Alternative name is '__bss_start'
LOAD:0000000000004053                 db    ? ;
LOAD:0000000000004054                 db    ? ;
LOAD:0000000000004055                 db    ? ;
LOAD:0000000000004056                 db    ? ;
LOAD:0000000000004057                 db    ? ;
LOAD:0000000000004057 LOAD            ends
LOAD:0000000000004057
.bss:0000000000004058 ; ===========================================================================
.bss:0000000000004058
.bss:0000000000004058 ; Segment type: Uninitialized
.bss:0000000000004058 ; Segment permissions: Read/Write
.bss:0000000000004058 _bss            segment qword public 'BSS' use64
.bss:0000000000004058                 assume cs:_bss
.bss:0000000000004058                 ;org 4058h
.bss:0000000000004058                 assume es:nothing, ss:nothing, ds:_data, fs:nothing, gs:nothing
.bss:0000000000004058                 public stdout@GLIBC_2_2_5
.bss:0000000000004058 ; FILE *stdout
.bss:0000000000004058 stdout@GLIBC_2_2_5 dq ?                 ; DATA XREF: LOAD:0000000000000500↑o
.bss:0000000000004058                                         ; deregister_tm_clones↑o ...
.bss:0000000000004058                                         ; Alternative name is '__TMC_END__'
.bss:0000000000004058                                         ; Alternative name is 'stdout'
.bss:0000000000004058                                         ; Copy of shared data
.bss:0000000000004060 completed_0     db ?                    ; DATA XREF: __do_global_dtors_aux+4↑r
.bss:0000000000004060                                         ; __do_global_dtors_aux+2C↑w
.bss:0000000000004061                 align 8
.bss:0000000000004068                 public board
.bss:0000000000004068 ; char board[]
.bss:0000000000004068 board           db ?                    ; DATA XREF: main+49↑o
.bss:0000000000004068                                         ; printBoard+22↑r ...
.bss:0000000000004069 board_1_        db ?                    ; DATA XREF: printBoard+18↑r
.bss:000000000000406A board2          db ?                    ; DATA XREF: printBoard+E↑r
.bss:000000000000406A                                         ; checkWin:loc_1682↑r ...
.bss:000000000000406B board3          db ?                    ; DATA XREF: printBoard+65↑r
.bss:000000000000406C board4          db ?                    ; DATA XREF: printBoard+5B↑r
.bss:000000000000406C                                         ; checkWin+154↑r ...
.bss:000000000000406D board5          db ?                    ; DATA XREF: printBoard+51↑r
.bss:000000000000406E board6          db ?                    ; DATA XREF: printBoard+A8↑r
.bss:000000000000406E                                         ; checkWin+1A1↑r
.bss:000000000000406F board7          db ?                    ; DATA XREF: printBoard+9E↑r
.bss:0000000000004070 board8          db ?                    ; DATA XREF: printBoard+94↑r
.bss:0000000000004070     

```

