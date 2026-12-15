#include <string.h>
#include <cell/fs/cell_fs_file_api.h>
#include <sys/timer.h>

#include "functions.h"
#include "hfw_settings.h"
#include "log.h"

#include "qcfw.h"

extern bool frameshift();

void hen_lv1_dead()
{
	while (1) {}
}

int32_t hen_lv1_hvcall_114(uint64_t phys_addr, uint64_t page_size, uint64_t size, uint64_t* out_lpar_addr)
{
	system_call_8(10, phys_addr, page_size, size, 0, 0, 0, 0, 114);

	if (out_lpar_addr != NULL)
		*out_lpar_addr = p2;

	return_to_user_prog(int32_t);
}

int32_t hen_lv1_hvcall_115(uint64_t lpar_addr)
{
	system_call_8(10, lpar_addr, 0, 0, 0, 0, 0, 0, 115);
	return_to_user_prog(int32_t);
}

bool hen_lv1_is_hvcall_114_exploited()
{
	uint64_t lpar_addr = 0;

	int32_t res = hen_lv1_hvcall_114(0, 12, 4096, &lpar_addr);
	if (res != 0)
		return false;

	res = hen_lv1_hvcall_115(lpar_addr);
	if (res != 0)
		return false;

	return true;
}

bool is_hen_lv1()
{
	return (qcfw_lv1_peek64(0x250) == 0xddccbbaa44332211ULL);
}

void hen_lv1_install_hvcall()
{
	system_call_1(8, 0x1340); // SYSCALL8_OPCODE_INSTALL_HEN_HVCALL
}

bool hen_lv1_run_exploit(bool showSuccess)
{
	if (is_hen_lv1())
	{
		if (showSuccess)
			PrintString(L"Already exploited!", XAI_PLUGIN, TEX_SUCCESS);

		return true;
	}

	while (!frameshift()) {}

	if (!hen_lv1_is_hvcall_114_exploited())
	{
		buzzer(TRIPLE_BEEP);
		hen_lv1_dead();
		return false;
	}

	hen_lv1_install_hvcall();

	if (!is_hen_lv1())
	{
		buzzer(DOUBLE_BEEP);
		hen_lv1_dead();
		return false;
	}

	buzzer(SINGLE_BEEP);

	if (showSuccess)
		PrintString(L"Success!", XAI_PLUGIN, TEX_SUCCESS);

	return true;
}

void hen_lv1_install_otheros()
{
	CellFsStat stat;
	const char *src = "/dev_usb000/dtbImage.ps3.fself";

	if (cellFsStat(src, &stat) != CELL_FS_SUCCEEDED)
	{
		src = "/dev_hdd0/hen/otheros/dtbImage.ps3.fself";

		if (cellFsStat(src, &stat) != CELL_FS_SUCCEEDED)
		{
			PrintString(L"File not found!", XAI_PLUGIN, TEX_ERROR);
			return;
		}
	}

	mount_dev_blind();

	cellFsUnlink("/dev_blind/ps2emu/ps2_emu.self");
	cellFsUnlink("/dev_blind/ps2emu/ps2_gxemu.self");

	cellFsUnlink("/dev_blind/sys/dtbImage.ps3.fself");

	if (stat.st_size > check_flash_free_space())
	{
		PrintString(L"Not enough space on /dev_flash!", XAI_PLUGIN, TEX_ERROR);
		return;
	}

	PrintString(L"Copying...", XAI_PLUGIN, TEX_INFO2);

	if (filecopy(src, "/dev_blind/sys/dtbImage.ps3.fself"))
	{
		cellFsUnlink("/dev_blind/sys/dtbImage.ps3.fself");

		PrintString(L"Copy failed!", XAI_PLUGIN, TEX_ERROR);
		return;
	}

	PrintString(L"Success!", XAI_PLUGIN, TEX_SUCCESS);
}

void hen_lv1_uninstall_otheros()
{
	CellFsStat stat;

	const char *emu = "/dev_hdd0/hen/restore/otheros/ps2_emu.self";
	const char *gxemu = "/dev_hdd0/hen/restore/otheros/ps2_gxemu.self";

	if (cellFsStat(emu, &stat) != CELL_FS_SUCCEEDED ||
		cellFsStat(gxemu, &stat) != CELL_FS_SUCCEEDED)
	{
		PrintString(L"Restore files not found!", XAI_PLUGIN, TEX_ERROR);
		return;
	}

	mount_dev_blind();

	if (cellFsStat("/dev_blind/sys/dtbImage.ps3.fself", &stat) == CELL_FS_SUCCEEDED)
	{
		if (cellFsUnlink("/dev_blind/sys/dtbImage.ps3.fself") != CELL_FS_SUCCEEDED)
		{
			PrintString(L"Remove failed!", XAI_PLUGIN, TEX_ERROR);
			return;
		}
	}

	PrintString(L"Restoring...", XAI_PLUGIN, TEX_INFO2);

	if (filecopy(emu, "/dev_blind/ps2emu/ps2_emu.self") ||
		filecopy(gxemu, "/dev_blind/ps2emu/ps2_gxemu.self"))
	{
		PrintString(L"Restore failed!", XAI_PLUGIN, TEX_ERROR);
		return;
	}

	PrintString(L"Success!", XAI_PLUGIN, TEX_SUCCESS);
}

void hen_lv1_boot_otheros()
{
	CellFsStat stat;
	if (cellFsStat("/dev_flash/sys/dtbImage.ps3.fself", &stat) != CELL_FS_SUCCEEDED)
	{
		PrintString(L"Install first!", XAI_PLUGIN, TEX_ERROR);
		return;
	}

	if (!hen_lv1_run_exploit(false))
		return;

	PrintString(L"Booting...", XAI_PLUGIN, TEX_INFO2);

	// 0x2F666C68 0x2F6F732F 0x6C76325F 0x6B65726E
	// /flh/os/lv2_kern

	{
		bool foundAddr = false;
		uint64_t addr = 0;

		for (uint64_t i = 0; i < (16 * 1024 * 1024); i += 4)
		{
			uint64_t v = qcfw_lv1_peek32(i);
			if (v != 0x2F666C68)
				continue;

			v = qcfw_lv1_peek32(i + 4);
			if (v != 0x2F6F732F)
				continue;

			v = qcfw_lv1_peek32(i + 8);
			if (v != 0x6C76325F)
				continue;

			v = qcfw_lv1_peek32(i + 12);
			if (v != 0x6B65726E)
				continue;

			foundAddr = true;
			addr = i;
			break;
		}

		if (!foundAddr)
		{
			PrintString(L"Offset not found!", XAI_PLUGIN, TEX_ERROR);
			return;
		}

		// 0x2F6C6F63 0x616C5F73 0x7973302F 0x7379732F 0x64746249 0x6D616765 0x2E707333 0x2E667365 0x6C660000
		// /local_sys0/sys/dtbImage.ps3.fself
		
		qcfw_lv1_poke32(addr, 0x2F6C6F63);
		qcfw_lv1_poke32(addr + 4, 0x616C5F73);
		qcfw_lv1_poke32(addr + 8, 0x7973302F);
		qcfw_lv1_poke32(addr + 12, 0x7379732F);
		qcfw_lv1_poke32(addr + 16, 0x64746249);
		qcfw_lv1_poke32(addr + 20, 0x6D616765);
		qcfw_lv1_poke32(addr + 24, 0x2E707333);
		qcfw_lv1_poke32(addr + 28, 0x2E667365);
		qcfw_lv1_poke32(addr + 32, 0x6C660000);

		qcfw_lv1_poke32(addr + 0x124, 0x1b); // 128M
	}

	{
		bool foundAddr = false;
		uint64_t addr = 0;

		for (uint64_t i = 0; i < (16 * 1024 * 1024); i += 4)
		{
			uint64_t v = qcfw_lv1_peek32(i);
			if (v != 0x7C7C1B78)
				continue;

			v = qcfw_lv1_peek32(i + 4);
			if (v != 0x7FC3F378)
				continue;

			v = qcfw_lv1_peek32(i + 8);
			if (v != 0x7F86E378)
				continue;

			foundAddr = true;
			addr = i;
			break;
		}

		if (!foundAddr)
		{
			PrintString(L"Offset2 not found!", XAI_PLUGIN, TEX_ERROR);
			return;
		}

		qcfw_lv1_poke32(addr, 0x3B837000);
	}

	{
		// 0xF821FF51 0x7C0802A6 0xFB610088 0xFB810090 0xFBC100A0 0x7C7C1B78

		bool foundAddr = false;
		uint64_t addr = 0;

		for (uint64_t i = 0; i < (16 * 1024 * 1024); i += 4)
		{
			uint64_t v = qcfw_lv1_peek32(i);
			if (v != 0xF821FF51)
				continue;

			v = qcfw_lv1_peek32(i + 4);
			if (v != 0x7C0802A6)
				continue;

			v = qcfw_lv1_peek32(i + 8);
			if (v != 0xFB610088)
				continue;

			v = qcfw_lv1_peek32(i + 12);
			if (v != 0xFB810090)
				continue;

			v = qcfw_lv1_peek32(i + 16);
			if (v != 0xFBC100A0)
				continue;

			v = qcfw_lv1_peek32(i + 20);
			if (v != 0x7C7C1B78)
				continue;

			foundAddr = true;
			addr = i;
			break;
		}

		if (!foundAddr)
		{
			PrintString(L"Offset3 not found!", XAI_PLUGIN, TEX_ERROR);
			return;
		}

		static const uint8_t payload[] = {
			0xE9, 0x45, 0x00, 0x10, 0xE8, 0xC5, 0x00, 0x18, 0x38, 0xC6, 0x80, 0x00, 0x38, 0xC6, 0x80, 0x00, 0x7C, 0xA8, 0x2B, 0x78, 0x7D, 0x08, 0x52, 0x14, 0x39, 0x08, 0x7F, 0xFF, 0x39, 0x08, 0x7F, 0xFF, 0x39, 0x08, 0x00, 0x02, 0x7C, 0x89, 0x23, 0x78, 0x38, 0xE0, 0x00, 0x00, 0x89, 0x48, 0x00, 0x00, 0x99, 0x49, 0x00, 0x00, 0x38, 0xE7, 0x00, 0x01, 0x39, 0x08, 0x00, 0x01, 0x39, 0x29, 0x00, 0x01, 0x7C, 0x07, 0x30, 0x00, 0x41, 0x82, 0x00, 0x08, 0x4B, 0xFF, 0xFF, 0xE4, 0x38, 0x60, 0x00, 0x00, 0x4E, 0x80, 0x00, 0x20
		};

		for (uint64_t i = 0; i < sizeof(payload); i += 4)
			qcfw_lv1_poke32(addr + i, *(const uint32_t*)(&payload[i]));
	}

	rebootXMB(SYS_LV2_REBOOT);
}