#include <string.h>

#include "frameshift.h"
#include "qcfw.h"

#define HC182 0x309E48ULL
#define PEEK_SIG 0xE9630018E96B0000ULL

void frameshift_dead()
{
	while (1) {}
}

int32_t do_frameshift()
{
	int32_t rc = frameshift_install();

	if (rc != 0) return rc;

	if (route_install() != 0) return 7;

	if (hc(182, HC182, 0, 0, 0, 0, 0, 0) != PEEK_SIG) {
		route_restore();
		return 8;
	}

	route_restore();

	// some of badwdsd hvcalls available here

	// patch 114

	// 0x2DCF50
	// 54 00 06 3E 2F 80 00 00 41 9E 00 28 38 60 00 00 38 80 00 00
	// 54 00 06 3E 60 00 00 00 48 00 00 28 38 60 00 00 38 80 00 00

	qcfw_lv1_poke64(0x2DCF50, 0x5400063E60000000ULL);
	qcfw_lv1_poke64(0x2DCF58, 0x4800002838600000ULL);

	// 0x2DD280
	// 7C 08 03 78 39 20 00 00 4B FF FB FD 7C 60 1B 78
	// 7C 08 03 78 39 20 00 01 4B FF FB FD 7C 60 1B 78

	qcfw_lv1_poke64(0x2DD280, 0x7C08037839200001ULL);

	return 0;
}

bool frameshift()
{
	return (do_frameshift() == 0);
}