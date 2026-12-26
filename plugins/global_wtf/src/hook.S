/* SPDX-License-Identifier: LicenseRef-WTFPL-plus */
/*
 * The global-WTF stub, x86-64.
 *
 * Entered in place of the client's own SStrCopy call:
 *
 *     41 B8 00 05 00 00      mov  r8d, 0x500        ; max length
 *     48 8D 0D ?? ?? ?? ??   lea  rcx, [rip+disp]  ; destination buffer
 *     48 8B D3               mov  rdx, rbx         ; source = the account name
 *     E8 ?? ?? ?? ??         call SStrCopy         <-- displaced by a jmp
 *
 * The last instruction is a 5-byte `call rel32`, exactly one complete
 * instruction and exactly the width of a `jmp rel32`, so the detour displaces
 * it whole and there is nothing to relocate.
 *
 * What the stub does is what the `globalsv` patch (St0nys-AIO-WoW-EXE-Patcher,
 * 32-bit version originally by FrostAtom) does to the 32-bit client:
 * leave the destination alone, and point the source at the literal "global"
 * instead of at the account name.  Every addon path the client builds from
 * this buffer then reads WTF\Account\global\..., so all accounts share one set
 * of SavedVariables.  The length limit drops from 0x500 to 0x7F to match --
 * 0x7F is what the 32-bit patch uses, and it is ample for "global".
 *
 * Two properties make this safe, and both are worth stating rather than
 * assuming:
 *
 *   - A `jmp` pushes no return address, so rsp on entry here is exactly what
 *     it was at the `call` being replaced.  The stub's own `call` then pushes
 *     one, putting the real SStrCopy at the same rsp alignment the original
 *     call would have.  Nothing about the caller's stack is disturbed.
 *
 *   - The stub writes rdx and r8d and nothing else.  Both are argument
 *     registers, both are caller-saved, and the displaced `call` was already
 *     free to destroy them.  So whatever the caller does after the return, no
 *     register it could have relied on has been changed -- the stub cannot
 *     corrupt the caller even in principle.  (Checked at the site as well:
 *     the instruction after the call reloads both before reading them.)
 *
 * The client is not re-entered through the patched site, so there is no
 * recursion to guard against: SStrCopy is the callee, not the caller.
 */

    .text
    .globl  global_wtf_stub
    .def    global_wtf_stub; .scl 2; .type 32; .endef
global_wtf_stub:
    leaq    global_wtf_name(%rip), %rdx      /* source: "global", not the account */
    movl    $0x7F, %r8d                      /* max length, as the 32-bit patch sets it */
    call    *global_wtf_real_copy(%rip)      /* the SStrCopy the site used to call */
    jmp     *global_wtf_resume(%rip)         /* -> the instruction after the call */

/* Carried in the plugin rather than borrowed from the client.
 *
 * The 32-bit patch pushes 0xA384A0, a "global" literal that happened to
 * already exist in Wow.exe's data.  Depending on that here would mean a
 * future release could drop an unrelated string and silently break this plugin;
 * a four-letter constant of our own costs nothing and cannot go missing. */
    .section .rdata,"dr"
    .globl  global_wtf_name
global_wtf_name:
    .asciz  "global"
