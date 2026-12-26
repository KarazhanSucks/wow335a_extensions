/* SPDX-License-Identifier: LicenseRef-WTFPL-plus */
/*
 * Preamble detour for the client's Lua Register(), x86-64.
 *
 * Register's first instruction is
 *
 *     48 89 5C 24 08      mov [rsp+8], rbx
 *
 * which is five bytes -- exactly one complete instruction, and exactly the
 * width of a `jmp rel32`.  Overwriting it with a jump and re-executing the
 * displaced instruction in the stub removes every piece of machinery a
 * general-purpose hook needs:
 *
 *   - A jmp does not push a return address, so rsp on entry here is exactly
 *     what it was at Register's entry.  `mov [rsp+8], rbx` therefore means
 *     the same thing here as it did there, and can be run verbatim instead
 *     of emulated.  (A `call`-based detour could not do this: the pushed
 *     return address would shift the slot by 8.)
 *
 *   - The displaced instruction is neither RIP-relative nor a branch, so
 *     there is nothing to relocate and no trampoline to allocate.  The stub
 *     simply resumes at Register+5.
 *
 *   - It touches no register the C++ side cares about, so the only saving
 *     needed is of the volatile registers the call clobbers.
 *
 * Stack alignment: at entry rsp == 8 (mod 16), the state a function sees
 * immediately after a call.  Seven pushes take it to 0 (mod 16), which is
 * what the ABI requires at the point of a call.  Seven pops restore it, and
 * the final jmp reaches Register+5 with rsp and every register exactly as
 * the original body expects.
 */

    .text
    .globl  bridge_register_stub
    .def    bridge_register_stub; .scl 2; .type 32; .endef
bridge_register_stub:
    movq    %rbx, 8(%rsp)           /* the displaced instruction */
    pushq   %rax
    pushq   %rcx
    pushq   %rdx
    pushq   %r8
    pushq   %r9
    pushq   %r10
    pushq   %r11
    call    bridge_on_register
    popq    %r11
    popq    %r10
    popq    %r9
    popq    %r8
    popq    %rdx
    popq    %rcx
    popq    %rax
    jmp     *bridge_resume(%rip)    /* -> Register + 5 */
