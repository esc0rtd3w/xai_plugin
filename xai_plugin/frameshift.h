// Frameshift
//
// This is a machine for making cows
//
// sagemono 2026
//
// https://venetiansnares.bandcamp.com/track/vache

#pragma once

typedef unsigned long long u64;
typedef unsigned int aq;
typedef long long bn;
static const u64 ah = (32768ULL << 48);
static const u64 cl = (256ULL << 16);
static const u64 cm = 3514424ULL;
static const u64 cn = 3547600ULL;
static const u64 co = 3186248ULL;
static const u64 cp = 3186268ULL;
static const u64 ar = (59747ULL << 48 | 24ULL << 32 | 59755ULL << 16);
static const u64 as = (59747ULL << 48 | 24ULL << 32 | 59395ULL << 16 | 32ULL);
static const int z = 28;
static const u64 ai = 16384ULL;
static const u64 at = 16404ULL;
static const int cq = 48;
static const int au = 100;
static const u64 cr = 2400000ULL;
static const int cs = 1;
static inline u64 av(u64 n, u64 aa, u64 ct, u64 ab, u64 cu, u64 cv) {
	register u64 r3 asm("r3") = aa, r4 asm("r4") = ct, r5 asm("r5") = ab, r6 asm("r6") = cu, r7 asm("r7") = cv, r11 asm("r11") = n;
	asm volatile ("sc" : "+r" (r3), "+r" (r4), "+r" (r5), "+r" (r6), "+r" (r7), "+r" (r11) : : "r0", "r8", "r9", "r10", "r12", "lr", "ctr", "xer", "cr0", "cr1", "cr5", "cr6", "cr7", "memory");
	return r3;
}
static u64 e(u64 aa) {
	return av(6, aa, 0, 0, 0, 0);
}
static void b(u64 aa, u64 k) {
	av(7, aa, k, 0, 0, 0);
}
static u64 mftb(void) {
	u64 l;
	asm volatile ("mftb %0" : "=r" (l));
	return l;
}
extern const unsigned char bo[];
__asm (".pushsection .text,\"ax\"\n.globl bo\nbo:\n  mflr 0\n  stdu 1,-0x20(1)\n  std 0,0x10(1)\n  mr 11,3\n  mr 3,4\n  mr 4,5\n  mr 5,6\n  mr 6,7\n  mr 7,8\n  mr 8,9\n  mr 9,10\n  sc 1\n  ld 0,0x10(1)\n  addi 1,1,0x20\n  mtlr 0\n  blr\n.popsection\n");
static u64 ac;
static u64 m;
static u64 v;
static u64 aw;
static u64 ay;
static const u64 az[] = { 3554272ULL, 3712232ULL, 3877112ULL };
static int bp(u64 f) {
	if ((f >> 40) != 8388608)
		return 0;
	u64 bq = e(f + 1000ULL * 8);
	if ((bq >> 40) != 8388608)
		return 0;
	int br = 0;
	for (int a = 0; a < 23; a++)
		if (e(f + (1000ULL + (u64)a) * 8) == bq)
			br++;
	return br >= 8;
}
static int route_install(void) {
	u64 f = 0;
	volatile u64 ba = 0;
	if (av(8, 30583, 36, (u64)(unsigned long)&ba, 0, 0) == 0 && ((u64)ba >> 40) == 8388608) {
		u64 l = e((u64)ba);
		if (bp(l))
			f = l;
	}
	for (unsigned int a = 0; f == 0 && a < sizeof az / sizeof az[0]; a++) {
		u64 l = ah + az[a];
		if (bp(l))
			f = l;
	}
	if (f == 0)
		return -1;
	u64 k[23];
	for (int a = 0; a < 23; a++)
		k[a] = e(f + (1000ULL + (u64)a) * 8);
	u64 bb = 0;
	int bc = 0;
	for (int a = 0; a < 23; a++) {
		if ((k[a] >> 40) != 8388608)
			continue;
		int ab = 0;
		for (int bd = 0; bd < 23; bd++)
			if (k[bd] == k[a])
				ab++;
		if (ab > bc) {
			bc = ab;
			bb = k[a];
		}
	}
	if (bc < 8)
		return -1;
	u64 q = 0;
	for (int a = 0; a < 22; a++)
		if (k[a] == bb && k[a + 1] == bb) {
			q = 1000ULL + (u64)a;
			break;
		}
	if (q == 0)
		return -1;
	m = f + q * 8;
	v = f + (q + 1) * 8;
	aw = e(m);
	ay = e(v);
	b(m, (u64)(unsigned long)bo);
	b(v, m);
	if (e(v) != m || e(m) != (u64)(unsigned long)bo) {
		b(m, aw);
		b(v, ay);
		return -1;
	}
	ac = q + 1;
	return 0;
}
static void route_restore(void) {
	if (!ac)
		return;
	b(m, aw);
	b(v, ay);
	ac = 0;
}
static u64 hc(u64 n, u64 cw, u64 cx, u64 cy, u64 cz, u64 da, u64 *bs, u64 *bt) {
	register u64 r3 asm("r3") = n, r4 asm("r4") = cw, r5 asm("r5") = cx, r6 asm("r6") = cy, r7 asm("r7") = cz, r8 asm("r8") = da, r9 asm("r9") = 0, r10 asm("r10") = 0, r11 asm("r11") = ac;
	asm volatile ("sc" : "+r" (r3), "+r" (r4), "+r" (r5), "+r" (r6), "+r" (r7), "+r" (r8), "+r" (r9), "+r" (r10), "+r" (r11) : : "r0", "r12", "lr", "ctr", "xer", "cr0", "cr1", "cr5", "cr6", "cr7", "memory");
	if (bs)
		*bs = r4;
	if (bt)
		*bt = r5;
	return r3;
}
static void bu(u64 de) {
	u64 df = mftb();
	while (mftb() - df < de)
	{
	}
}
static u64 bw(u64 dg, u64 ad, u64 w, u64 aj, u64 *bx, u64 *by) {
	register u64 r3 asm("r3") = 158, r4 asm("r4") = dg, r5 asm("r5") = ad, r6 asm("r6") = w, r7 asm("r7") = aj, r8 asm("r8") = 0, r9 asm("r9") = 0, r10 asm("r10") = 0, r11 asm("r11") = ac;
	asm volatile ("sc" : "+r" (r3), "+r" (r4), "+r" (r5), "+r" (r6), "+r" (r7), "+r" (r8), "+r" (r9), "+r" (r10), "+r" (r11) : : "r0", "r12", "lr", "ctr", "xer", "cr0", "cr1", "cr5", "cr6", "cr7", "memory");
	if (bx)
		*bx = r5;
	if (by)
		*by = r6;
	return r3;
}
static u64 bg(u64 s, u64 *ad, u64 bz) {
	u64 aj = (bz & (16383ULL << 48 | 65535ULL << 32 | 65535ULL << 16 | 61440ULL)) | 2;
	u64 w = ((bz >> 12) << 7) | 1;
	u64 ak = 0, bh = 0;
	bw(s, *ad, w, aj, &ak, &bh);
	u64 dh = bw(s, *ad, w, aj, &ak, &bh);
	*ad += 8;
	if (dh == 0 && (ak == w || ak == (w | 2ULL)))
		return bh & ~4095ULL;
	return ~0ULL;
}
static void x(u64 di, u64 dj) {
	for (int c = 0; c < 512; c++) {
		b(di + 8ULL * (u64)c, 0);
		b(dj + 8ULL * (u64)c, 0);
	}
}
static int dk(const u64 *j, int g) {
	if (!cs || g < 3)
		return 1;
	u64 s = 0;
	hc(4, 0, 0, 0, 0, 0, &s, 0);
	u64 bi = 1024;
	u64 bj = bg(s, &bi, j[g - 1]);
	u64 al = bg(s, &bi, j[g - 2]);
	u64 r3 = bg(s, &bi, j[g - 3]);
	if (bj == ~0ULL && al == ~0ULL && r3 == ~0ULL)
		return 1;
	return (bj != ~0ULL && al != ~0ULL && r3 != ~0ULL && bj == al + 16384ULL && al == r3 + 16384ULL);
}
static inline int frameshift_install(void) {
	const u64 ca = (u64)(cl);
	if (route_install() != 0)
		return 1;
	u64 am = 0, ae = 0;
	for (u64 h = 4194304; h < 10485760 && ae == 0; h += 4096) {
		int cb = 1;
		for (int c = 0; c < 512; c++)
			if (e(ah + h + 8ULL * (u64)c) != 0) {
				cb = 0;
				break;
			}
		if (!cb)
			continue;
		if (am == 0)
			am = h;
		else
			ae = h;
	}
	if (ae == 0) {
		route_restore();
		return 1;
	}
	const u64 t = ah + am, dl = ca + am;
	const u64 i = ah + ae, bk = ca + ae;
	const u64 d = i + 64, cc = bk + 64;
	const u64 cd = i + 256, dm = bk + 256;
	const u64 dn = d + 32;
	b(i + 0, dm);
	b(i + 8, cm);
	b(i + 16, 0);
	b(d + 8, cn);
	b(d + 16, (32767ULL << 48 | 65535ULL << 32));
	b(d + 24, (64512ULL << 48));
	b(d + 32, 0);
	b(d + 40, 209ULL);
	b(d + 72, 238ULL);
	b(d + 80, ar);
	b(d + 88, (63843ULL << 48 | 192ULL << 32 | 63843ULL << 16 | 200ULL));
	b(d + 96, (20096ULL << 48 | 32ULL << 32));
	b(d + 104, as);
	b(d + 112, (63499ULL << 48 | 63843ULL << 16 | 192ULL));
	b(d + 120, (20096ULL << 48 | 32ULL << 32));
	b(d + 128, 0);
	b(d + 136, 0);
	for (int a = 0; a < 512; a++)
		b(t + 8ULL * (u64)a, bk);
	{
		static const u64 y[] = { (31848ULL << 48 | 7032ULL << 32 | 63594ULL << 16 | 48ULL), (59754ULL << 48 | 8ULL << 32 | 63848ULL << 16), (59754ULL << 48 | 16ULL << 32 | 63848ULL << 16 | 8ULL), (14632ULL << 48 | 16ULL << 32 | 63784ULL << 16 | 16ULL), (63784ULL << 48 | 24ULL << 32 | 14688ULL << 16), (63848ULL << 48 | 65520ULL << 32 | 59688ULL << 16 | 200ULL), (59786ULL << 48 | 24ULL << 32 | 32041ULL << 16 | 24632ULL), (59754ULL << 48 | 40ULL << 32 | 32041ULL << 16 | 23416ULL), (63784ULL << 48 | 65528ULL << 32 | 15712ULL << 16 | 4919ULL), (24939ULL << 48 | 49374ULL << 32 | 37226ULL << 16 | 32ULL), (15648ULL << 48 | 48ULL << 32 | 24873ULL << 16 | 40520ULL), (33130ULL << 48 | 80ULL << 32 | 37225ULL << 16), (33130ULL << 48 | 84ULL << 32 | 37225ULL << 16 | 4ULL), (33130ULL << 48 | 88ULL << 32 | 37225ULL << 16 | 8ULL), (33130ULL << 48 | 92ULL << 32 | 37225ULL << 16 | 12ULL), (33130ULL << 48 | 96ULL << 32 | 37225ULL << 16 | 16ULL), (59753ULL << 48 | 63850ULL << 16 | 128ULL), (15648ULL << 48 | 48ULL << 32 | 24873ULL << 16 | 40540ULL), (33130ULL << 48 | 104ULL << 32 | 37225ULL << 16), (33130ULL << 48 | 108ULL << 32 | 37225ULL << 16 | 4ULL), (33130ULL << 48 | 112ULL << 32 | 37225ULL << 16 | 8ULL), (33130ULL << 48 | 116ULL << 32 | 37225ULL << 16 | 12ULL), (33130ULL << 48 | 120ULL << 32 | 37225ULL << 16 | 16ULL), (59753ULL << 48 | 63850ULL << 16 | 136ULL), (15648ULL << 48 | 48ULL << 32 | 24873ULL << 16 | 40520ULL), (31744ULL << 48 | 18540ULL << 32 | 31744ULL << 16 | 1196ULL), (31744ULL << 48 | 20396ULL << 32 | 31744ULL << 16 | 1196ULL), (19456ULL << 48 | 300ULL << 32 | 14432ULL << 16), (20096ULL << 48 | 32ULL << 32 | 24576ULL << 16) };
		b(cd, ((u64)(1027604480U | (aq)((cc >> 16) & 65535)) << 32) | (u64)(1632239616U | (aq)(cc & 65535)));
		for (unsigned int p = 0; p < sizeof y / sizeof y[0]; p++)
			b(cd + 8ULL + 8ULL * (u64)p, y[p]);
	}
	u64 ce = 0, cf = 0;
	int cg = 0;
	for (bn bl = (bn)((ai - 128) / 128); bl >= 0; bl--) {
		u64 h = (u64)bl * 128;
		if (h > at || ((at - h) % z) != 0)
			continue;
		u64 p = (at - h) / z;
		if ((p + 1) * z > ai)
			continue;
		int ch = 0;
		for (u64 a = 1; a <= p; a++)
			if (((h + z * a) % ai) == 0) {
				ch = 1;
				break;
			}
		if (ch)
			continue;
		ce = h;
		cf = p;
		cg = 1;
		break;
	}
	if (!cg) {
		x(t, i);
		route_restore();
		return 1;
	}
	const u64 dp = (cf + 1) * z;
	const u64 dq = (112ULL << 2) | (1ULL << 40);
	const u64 dr = dl & (65535ULL << 16 | 65535ULL);
	for (int ci = 0; ci < cq; ci++) {
		u64 q = 0;
		if (hc(0, (0), (12), 0, 0, 0, (&q), 0) != 0)
			break;
	}
	static u64 j[12];
	static u64 u[108];
	int cj = 0, g = 0, an = 0;
	do {
		for (int a = 0; a < 12; a++) {
			u64 o = 0;
			if (hc(0, (ai), (14), 0, 0, 0, (&o), 0) != 0 || o == 0)
				break;
			j[g++] = o;
		}
		if (g < 2) {
			g = 0;
			break;
		}
		for (int c = 0; c < au && an < au + 8; c++) {
			u64 o = 0;
			if (hc(0, (0), (12), 0, 0, 0, (&o), 0) != 0)
				break;
			u[an++] = o;
		}
		if (dk(j, g) && hc(241, 0, j[g - 1] + ce, dp, dq, dr, 0, 0) == 0) {
			bu(cr);
			hc(242, 0, 0, 0, 0, 0, 0, 0);
		}
		for (int c = an - 1; c >= 0; c--) {
			if (u[c] == 0)
				continue;
			hc(13, (u[c]), 0, 0, 0, 0, 0, 0);
			u[c] = 0;
			if ((aq)(e(dn) >> 32) == 322420958U) {
				cj = 1;
				break;
			}
		}
	} while (0);
	for (int c = an - 1; c >= 0; c--)
		if (u[c]) {
			hc(13, (u[c]), 0, 0, 0, 0, 0, 0);
			u[c] = 0;
		}
	for (int a = 0; a < g; a++)
		if (j[a]) {
			hc(13, (j[a]), 0, 0, 0, 0, 0, 0);
			j[a] = 0;
		}
	bu(79800000ULL * 2);
	if (!cj) {
		x(t, i);
		route_restore();
		return 2;
	}
	if (e(d + 128) != ar || e(d + 136) != as) {
		x(t, i);
		route_restore();
		return 3;
	}
	if (hc(182, co, 0, 0, 0, 0, 0, 0) != ar || hc(182, cp, 0, 0, 0, 0, 0, 0) != as) {
		x(t, i);
		route_restore();
		return 4;
	}
	u64 ao = hc(182, 3620432ULL, 0, 0, 0, 0, 0, 0);
	if (ao < (80ULL << 16) || ao >= (2048ULL << 16) || (ao & 7)) {
		x(t, i);
		route_restore();
		return 5;
	}
	const u64 ck = (48879ULL << 48 | 48879ULL << 32 | 48879ULL << 16 | 48879ULL);
	const u64 af = ao + 56ULL;
	const u64 ds = hc(182, af, 0, 0, 0, 0, 0, 0);
	u64 dt = hc(183, af, ck, 0, 0, 0, 0, 0);
	u64 du = hc(182, af, 0, 0, 0, 0, 0, 0);
	{
		const u64 ap = 3616008ULL;
		const u64 bm = 304ULL;
		const u64 ag = 320ULL;
		const u64 y = 2919296ULL;
		if (hc(182, bm, 0, 0, 0, 0, 0, 0) == 0 && hc(182, ag, 0, 0, 0, 0, 0, 0) == 0 && hc(182, ag + 8ULL, 0, 0, 0, 0, 0, 0) == 0 && hc(182, ap + 34 * 8, 0, 0, 0, 0, 0, 0) == y && hc(182, ap + 35 * 8, 0, 0, 0, 0, 0, 0) == y) {
			hc(183, bm, (59491ULL << 48 | 20096ULL << 16 | 32ULL), 0, 0, 0, 0, 0);
			hc(183, ag, (63619ULL << 48 | 14432ULL << 16), 0, 0, 0, 0, 0);
			hc(183, ag + 8ULL, (20096ULL << 48 | 32ULL << 32), 0, 0, 0, 0, 0);
			hc(183, ap + 34 * 8, bm, 0, 0, 0, 0, 0);
			hc(183, ap + 35 * 8, ag, 0, 0, 0, 0, 0);
		}
	}
	hc(183, af, ds, 0, 0, 0, 0, 0);
	int dv = (du == ck && dt == af);
	x(t, i);
	route_restore();
	return dv ? 0 : 6;
}
