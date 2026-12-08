extern uint64_t qcfw_lv1_peek64(uint64_t addr);
extern void qcfw_lv1_poke64(uint64_t addr, uint64_t val);

extern uint32_t qcfw_lv1_peek32(uint64_t addr);
extern void qcfw_lv1_poke32(uint64_t addr, uint32_t val);

extern bool qcfw_is_stagex();

extern bool qcfw_is_nor();
extern bool qcfw_is_emmc();

extern bool qcfw_dump_nor_to_file(uint32_t offset, uint32_t size, const char* filePath, uint32_t chunk_size);
extern bool qcfw_dump_emmc_to_file(uint64_t offset, uint64_t size, const char* filePath, uint32_t chunk_size);

extern bool qcfw_install_stagex(bool showSuccess);
extern bool qcfw_install_qcfw();

extern bool qcfw_dump_nor_to_usb();

extern bool qcfw_dump_emmc_to_usb_256M();
extern bool qcfw_dump_emmc_to_usb_12G();