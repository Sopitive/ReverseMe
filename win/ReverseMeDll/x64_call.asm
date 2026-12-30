.code

; uint64_t InvokeOriginal(void* fn, uint64_t v_rcx, uint64_t v_rdx, uint64_t v_r8, uint64_t v_r9, int numArgs, uint64_t* stackArgs)
; rcx = fn, rdx = v_rcx, r8 = v_rdx, r9 = v_r8
; at entry [rsp] is the return address and the next 20h bytes the shadow space, so the stack arguments are
; [rsp+28h] = v_r9, [rsp+30h] = numArgs, [rsp+38h] = stackArgs
InvokeOriginal PROC
    push rbx
    push rdi
    push rsi
    ; rsp = EntryRsp - 24

    sub rsp, 60h ; 96 bytes. Total shift 120 (0x78). 
    ; EntryRsp was 16n - 8.
    ; rsp = 16n - 8 - 120 = 16n - 128. (16-aligned).
    
    mov rax, rcx        ; target fn
    
    ; Offsets from current rsp to entry-args: current_shift(0x78) + entry_offset
    mov r10, [rsp+0A0h]            ; v_r9      ([rsp+28h] + 0x78)
    mov r11d, dword ptr [rsp+0A8h] ; numArgs   ([rsp+30h] + 0x78)
    mov rbx, [rsp+0B0h]            ; stackArgs ([rsp+38h] + 0x78)

    ; Set up registers for target
    mov rcx, rdx
    mov rdx, r8
    mov r8,  r9
    mov r9,  r10

    ; If target has 5 or more args, copy them from stackArgs buffer to our stack
    cmp r11d, 5
    jl call_it
    mov rdi, [rbx]
    mov [rsp+20h], rdi ; Target Arg 5
    
    cmp r11d, 6
    jl call_it
    mov rdi, [rbx+8]
    mov [rsp+28h], rdi ; Target Arg 6

    cmp r11d, 7
    jl call_it
    mov rdi, [rbx+10h]
    mov [rsp+30h], rdi ; Target Arg 7

    cmp r11d, 8
    jl call_it
    mov rdi, [rbx+18h]
    mov [rsp+38h], rdi ; Target Arg 8

    cmp r11d, 9
    jl call_it
    mov rdi, [rbx+20h]
    mov [rsp+40h], rdi ; Target Arg 9

    cmp r11d, 10
    jl call_it
    mov rdi, [rbx+28h]
    mov [rsp+48h], rdi ; Target Arg 10

call_it:
    call rax

    add rsp, 60h
    pop rsi
    pop rdi
    pop rbx
    ret
InvokeOriginal ENDP

END
