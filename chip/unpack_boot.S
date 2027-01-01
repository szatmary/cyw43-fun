@ SPDX-License-Identifier: MIT
@ Starts a packed firmware that lies at address 0: moves the unpacker, its job and the packed bytes, which follow this,
@ to TO, out of the way of what comes out, and goes on there. tools/pack.py gives TO, BYTES and STACK.
    .syntax unified
    .cpu cortex-m3
    .thumb
    .word STACK
    .word start + 1
start:
    adr r0, packed
    ldr r1, =TO
    ldr r2, =TO + BYTES
1:  ldr r3, [r0], #4
    str r3, [r1], #4
    cmp r1, r2
    blo 1b
    ldr r1, =TO + 1
    bx r1
    .ltorg
    .align 2
packed:
