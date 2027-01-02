/* RAM of the Wi-Fi CPU, without 4 KB for the stack and what is above it, see box.h */
MEMORY { ram : ORIGIN = 0, LENGTH = 0x7f7c0 - 0x1000 }
SECTIONS {
  .text 0 : { KEEP(*(.vec)) . = 0x400; KEEP(*(.text.keep)) *(.text*) _etext = .; *(.rodata*) . = ALIGN(4); } > ram
  .data : { *(.data*) . = ALIGN(4); } > ram
  .bss (NOLOAD) : { _sbss = .; KEEP(*(.bss.keep)) *(.bss*) *(COMMON) . = ALIGN(4); _ebss = .; } > ram
  .rest (NOLOAD) : { . = ALIGN(16); _rest = .; KEEP(*(.rest)) } > ram  /* and all that follows, see cyw_rest() */
  /DISCARD/ : { *(.ARM.*) *(.comment) }
}
ASSERT(SIZEOF(.rest) <= ORIGIN(ram) + LENGTH(ram) - _rest, "The chip has too little memory left for the blocks of received and sent data. Switch something off.")
