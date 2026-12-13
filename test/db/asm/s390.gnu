ad "sam24" 010c
ad "nopr" 0700
ad "nop 0" 47000000
ad "nop 0(%r1,%r0)" 47010000
ad "lr %r1,%r2" 1812
ad "svc 255" 0aff
ad "msgr %r6,%r8" b90c0068
ad "ear %r2,%a3" b24f0023
ad "lctl %c1,%c2,4095(%r3)" b7123fff
ad "cdgbr %f3,%r4" b3a50034
ad "iedtr %f15,%f9,%r15" b3f690ff
ad "rrxtr %f2,%f2,%r3,5" b3ff2523
ad "sdtra %f7,%f3,%f14,8" b3d3e873
ad "ipte %r1,%r2" b2210012
ad "ipte %r1,%r2,%r4" b2214012
ad "ipte %r1,%r2,%r4,3" b2214312
ad "lghi %r1,-32768" a7198000
ad "lghi %r1,32767" a7197fff
ad "afi %r1,-2147483648" c21980000000
ad "llilf %r1,4294967295" c01fffffffff
ad "l %r3,0" 58300000
ad "la %r4,8(%r15)" 4140f008
ad "l %r4,1(%r3,%r5)" 58435001
ad "lg %r1,-524288(%r5,%r2)" e31520008004
ad "lg %r1,524287(%r2)" e3102fff7f04
ad "og %r3,74565(%r4,%r7)" e33473451281
ad "mvhi 291(%r7),165" e54c712300a5
ad "mvck 2(%r2,%r1),3(%r3),%r4" d92410023003
ad "mvc 0(1,%r0),0" d20000000000
ad "mvc 1(256,%r2),2(%r3)" d2ff20013002
ad "dp 291(1,%r7),291(16,%r7)" fd0f71237123
ad "dp 291(6,%r7),291(6,%r7)" fd5571237123
ad "j 0x00000002" a7f40001
ad "j 0x0000fffe" a7f47fff
ad "j 0xffffffffffff0000" a7f48000
ad "j 0x00010002" a7f40001 0x10000
ad "j 0x00000000" a7f48000 0x10000
ad "jg 0xfffffffe" c0f47fffffff
ad "jg 0xffffffff00000000" c0f480000000
ad "clgrj %r3,%r3,5,0x00000246" ec3301235065
ad "vl %v3,0(%r2)" e73020000006
ad "vl %v3,0(%r2),3" e73020003006
ad "vlr %v31,%v31" e7ff00000c56
ad "vperm %v16,%v17,%v18,%v19" e70120003f8c
ad "vfaebs %v0,%v1,%v2" e70120100082
ad "vfaefs %v3,%v3,%v3,4" e73330502082
ad "vesrag %v3,%v3,291(%r7)" e7337123303a
ad "vgef %v3,291(%v0,%r5),5" e73051235013
ad "vgeg %v3,291(%v0,%r0),5" e73001235012
ad "vgef %v3,291(%v20,%r0),5" e73401235413
ad "vgef %v3,291(%v20,%r5),5" e73451235413
ad "vscef %v3,291(%v4,%r7),5" e7347123501b
ad "vsceg %v3,291(%v4,%r7),5" e7347123501a
ad "vno %v3,%v3,%v3" e7333000006b
ad "vno %v20,%v21,%v21" e74550000e6b

a "nop" 47000000
a "lr r1, r2" 1812
a "iedtr f15, f9, f15" b3f690ff
a "lghi r1, 0xffff" a719ffff
a "tr 0x1f0(0xe9, r10), 0x791(r6)" dce8a1f06791
a "mvc 0(1), 0" d20000000000
a "j -65536" a7f48000
a "vnot v3, v3" e7333000006b
a "vnot v20, v21" e74550000e6b
a "vgef v3, 291(v20), 5" e73401235413

!a "lr r1, r2,"
!a "lr r1,, r2"
!a "lr r1, r16"
!a "lr r1, r2junk"
!a "cdgbr f3, f4"
!a "vlr v32, v0"
!a "vl v3"
!a "vgef v3, 291(r4,r7), 5"
!a "vgef v3, 291(v4,v7), 5"
!a "vgef v3, 291(r5), 5"
!a "l r1, 4096(r2)"
!a "l r1, 0(r2,)"
!a "l r1, 0(r2"
!a "l r1, 0()"
!a "lg r1, -524289(r2)"
!a "mvc 0, 0"
!a "mvc 0(0,r1), 0"
!a "mvc 0(257,r1), 0"
!a "svc -1"
!a "svc 256"
!a "lghi r1, -32769"
!a "llilf r1, 4294967296"
!a "j 65536"
!a "j -65538"
!a "j 65535"
!a "j -65535"
!a "j 0x20000" 0x10000
!a "jg 0x100000000"
!a "jg 0x10000000000000000"
!d 18
!d a7f400
!d e74550000e
