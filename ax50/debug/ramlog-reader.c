// GIC watchdog probe for GRX500: arm, pet for a while, then let it expire.
#include <linux/module.h>
#include <linux/io.h>
#include <linux/timer.h>
#include <linux/jiffies.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>

#define GIC_PHYS	0x12320000
#define VL		0x8000
#define WD_MAP		(VL + 0x40)
#define WD_CONFIG0	(VL + 0x90)
#define WD_COUNT0	(VL + 0x94)
#define WD_INITIAL0	(VL + 0x98)
#define RCU_PHYS	0x16000000
#define RCU_WDT_RST_EN	0x50

static unsigned int count = 0xffffffff, type = 1, pet_secs = 20, rcu = 0xf;
module_param(count, uint, 0444);
module_param(type, uint, 0444);
module_param(pet_secs, uint, 0444);
module_param(rcu, uint, 0444);
static unsigned int disarm, magic, dump_phys, dump_len = 0x40000;
module_param(disarm, uint, 0444);
module_param(magic, uint, 0444);
module_param(dump_phys, uint, 0444);
module_param(dump_len, uint, 0444);
static void *ram;

static ssize_t ram_read(struct file *f, char __user *b, size_t n, loff_t *o)
{
	return simple_read_from_buffer(b, n, o, ram, dump_len);
}
static const struct proc_ops ram_ops = { .proc_read = ram_read };

static void __iomem *gic, *rcub;
static struct timer_list t;
static unsigned long stop_at;

static void arm(void)
{
	__raw_writel(0, gic + WD_CONFIG0);
	__raw_writel(count, gic + WD_INITIAL0);
	__raw_writel((type << 1) | 1, gic + WD_CONFIG0);
}

static void tick(struct timer_list *unused)
{
	if (time_before(jiffies, stop_at)) {
		arm();
		mod_timer(&t, jiffies + HZ);
	} else {
		pr_emerg("wdtest: stopped petting, cfg=%08x cnt=%08x\n",
			 __raw_readl(gic + WD_CONFIG0), __raw_readl(gic + WD_COUNT0));
	}
}

static int __init wdtest_init(void)
{
	gic = ioremap(GIC_PHYS, 0x20000);
	rcub = ioremap(RCU_PHYS, 0x100);
	if (!gic || !rcub)
		return -ENOMEM;
	pr_emerg("wdtest: before cfg=%08x init=%08x cnt=%08x map=%08x rcu50=%08x\n",
		 __raw_readl(gic + WD_CONFIG0), __raw_readl(gic + WD_INITIAL0),
		 __raw_readl(gic + WD_COUNT0), __raw_readl(gic + WD_MAP),
		 __raw_readl(rcub + RCU_WDT_RST_EN));
	if (dump_phys) {
		ram = memremap(dump_phys, dump_len, MEMREMAP_WB);
		if (ram && magic) {
			unsigned int i;
			for (i = 0; i < dump_len / 4; i++)
				((u32 *)ram)[i] = magic ^ i;
		}
		if (ram)
			proc_create("ramlog", 0400, NULL, &ram_ops);
	}
	if (disarm) {
		__raw_writel(0, gic + WD_CONFIG0);
		pr_emerg("wdtest: disarmed cfg=%08x\n", __raw_readl(gic + WD_CONFIG0));
	}
	if (!count)
		return 0;
	__raw_writel(__raw_readl(rcub + RCU_WDT_RST_EN) | rcu, rcub + RCU_WDT_RST_EN);
	stop_at = jiffies + pet_secs * HZ;
	timer_setup(&t, tick, 0);
	arm();
	pr_emerg("wdtest: armed cfg=%08x init=%08x cnt=%08x rcu50=%08x\n",
		 __raw_readl(gic + WD_CONFIG0), __raw_readl(gic + WD_INITIAL0),
		 __raw_readl(gic + WD_COUNT0), __raw_readl(rcub + RCU_WDT_RST_EN));
	mod_timer(&t, jiffies + HZ);
	return 0;
}

static void __exit wdtest_exit(void)
{
	if (count) {
		del_timer_sync(&t);
		__raw_writel(0, gic + WD_CONFIG0);
	}
	if (ram) {
		remove_proc_entry("ramlog", NULL);
		memunmap(ram);
	}
	pr_emerg("wdtest: exit cfg=%08x cnt=%08x\n",
		 __raw_readl(gic + WD_CONFIG0), __raw_readl(gic + WD_COUNT0));
	iounmap(gic);
	iounmap(rcub);
}
module_init(wdtest_init);
module_exit(wdtest_exit);
MODULE_LICENSE("GPL");
