; HookThunks.asm (FIXED)
; 16 explicit naked thunks for HookManager.
;
; ALIGNMENT ANALYSIS:
;   Entry: RSP = X - 8 (X is 16-aligned)
;   Push RCX, RDX, R8, R9: RSP = X - 40 (16-aligned)
;   Sub RSP, 38h: RSP = X - 96 (16-aligned)
;
;   OFFSETS FROM CURRENT RSP:
;     [RSP + 00h..1Fh] = Shadow Space (mandatory 32 bytes)
;     [RSP + 28h]      = Param 5 (r9_in)
;     [RSP + 30h]      = Param 6 (retAddr)
;     [RSP + 38h]      = Param 7 (stackArgs)
;     --- Frame End ---
;     [RSP + 38h] ... no, sub 38h means top of frame is RSP + 38h
;     [RSP + 38h] = saved rcx
;     [RSP + 40h] = saved rdx
;     [RSP + 48h] = saved r8
;     [RSP + 50h] = saved r9
;     [RSP + 58h] = retAddr (entry RSP)
;     [RSP + 80h] = arg5 of original (entry RSP + 28h)

EXTERN OnCallThunk : PROC

.code

THUNK MACRO index
HookThunk_&index PROC
    push    r9
    push    r8
    push    rdx
    push    rcx
    sub     rsp, 38h            ; Shadow(20h) + 3 Params(18h) = 38h. Total shift 58h.

    mov     rdx, [rsp+38h]      ; arg2 = rcx_in
    mov     r8,  [rsp+40h]      ; arg3 = rdx_in
    mov     r9,  [rsp+48h]      ; arg4 = r8_in
    
    mov     rax, [rsp+50h]      ; r9_in
    mov     [rsp+20h], rax      ; param 5
    
    mov     rax, [rsp+58h]      ; retAddr
    mov     [rsp+28h], rax      ; param 6
    
    lea     rax, [rsp+80h]      ; stackArgs (entry RSP + 28h: past the return address and the shadow space)
    mov     [rsp+30h], rax      ; param 7
    
    mov     rcx, index
    call    OnCallThunk
    
    add     rsp, 38h
    pop     rcx
    pop     rdx
    pop     r8
    pop     r9
    ret
HookThunk_&index ENDP
ENDM

i = 0
REPT 16
    THUNK %i
    i = i + 1
ENDM

END
