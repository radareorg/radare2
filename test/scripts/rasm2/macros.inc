.macro dclw x,y,z=0x142
    .int32 (x)*0x1000000+(y)
    .int16 z
.endmacro

.macro twice value
    dclw 0,value
    dclw 0,value
.endmacro
