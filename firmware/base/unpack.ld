SECTIONS {
  .text 0 : { *(.entry) *(.text*) . = ALIGN(4); job = .; }
  .no : { *(.rodata*) *(.data*) *(.bss*) *(COMMON) }
  ASSERT(SIZEOF(.no) == 0, "the unpacker must not have data, it runs at any address")
  ASSERT(SIZEOF(.text) <= 2048, "longer than UNPACK_CODE in unpack.h")
  /DISCARD/ : { *(.ARM.*) *(.comment) }
}
