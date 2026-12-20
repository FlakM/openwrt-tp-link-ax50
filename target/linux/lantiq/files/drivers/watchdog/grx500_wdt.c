// SPDX-License-Identifier: GPL-2.0-only
/*
 * GRX500 watchdog, backed by the MIPS GIC VP-local watchdog of CPU0.
 *
 * The VP-local register block addresses the VP executing the access, so
 * every register access is done on CPU0.
 */

#include <linux/bits.h>
#include <linux/mod_devicetable.h>
#include <linux/module.h>
#include <linux/platform_device.h>
#include <linux/smp.h>
#include <linux/watchdog.h>

#include <asm/mips-cps.h>
#include <lantiq_soc.h>

GIC_VX_ACCESSOR_RW(32, 0x090, wd_config0)
GIC_VX_ACCESSOR_RW(32, 0x098, wd_initial0)

#define GIC_WD_CONFIG0_START	BIT(0)
#define GIC_WD_CONFIG0_TYPE_SCD	(1 << 1)
#define GIC_WD_CONFIG0_WAIT	BIT(5)
#define GIC_WD_RUN		(GIC_WD_CONFIG0_START | GIC_WD_CONFIG0_TYPE_SCD | \
				 GIC_WD_CONFIG0_WAIT)

/* per-VPE NMI reset enable */
#define RCU_WDT_NMI_RST		0x50
#define RCU_WDT_NMI_RST_ALL	0xf

#define GRX500_WDT_CPU		0
#define GRX500_WDT_TIMEOUT	60

static bool nowayout = WATCHDOG_NOWAYOUT;
module_param(nowayout, bool, 0);
MODULE_PARM_DESC(nowayout, "Watchdog cannot be stopped once started");

static void grx500_wdt_arm(void *unused)
{
	write_gic_vl_wd_map(GIC_MAP_PIN_MAP_TO_NMI);
	write_gic_vl_wd_config0(0);
	write_gic_vl_wd_initial0(U32_MAX);
	write_gic_vl_wd_config0(GIC_WD_RUN);
}

static void grx500_wdt_disarm(void *unused)
{
	write_gic_vl_wd_config0(0);
}

static void grx500_wdt_running(void *running)
{
	*(bool *)running = read_gic_vl_wd_config0() & GIC_WD_CONFIG0_START;
}

static int grx500_wdt_start(struct watchdog_device *wdd)
{
	ltq_rcu_w32_mask(0, RCU_WDT_NMI_RST_ALL, RCU_WDT_NMI_RST);

	return smp_call_function_single(GRX500_WDT_CPU, grx500_wdt_arm, NULL, 1);
}

static int grx500_wdt_ping(struct watchdog_device *wdd)
{
	return smp_call_function_single(GRX500_WDT_CPU, grx500_wdt_arm, NULL, 1);
}

static int grx500_wdt_stop(struct watchdog_device *wdd)
{
	return smp_call_function_single(GRX500_WDT_CPU, grx500_wdt_disarm, NULL, 1);
}

static const struct watchdog_info grx500_wdt_info = {
	.options = WDIOF_SETTIMEOUT | WDIOF_KEEPALIVEPING | WDIOF_MAGICCLOSE,
	.identity = "GRX500 GIC watchdog",
};

static const struct watchdog_ops grx500_wdt_ops = {
	.owner = THIS_MODULE,
	.start = grx500_wdt_start,
	.stop = grx500_wdt_stop,
	.ping = grx500_wdt_ping,
};

static struct watchdog_device grx500_wdt_dev = {
	.info = &grx500_wdt_info,
	.ops = &grx500_wdt_ops,
	.timeout = GRX500_WDT_TIMEOUT,
	.min_timeout = 1,
	/* resets 13-18 s after the last ping; let the core ping in between */
	.max_hw_heartbeat_ms = 8 * 1000,
};

static int grx500_wdt_probe(struct platform_device *pdev)
{
	struct watchdog_device *wdd = &grx500_wdt_dev;
	bool running = false;
	int ret;

	if (!mips_gic_present())
		return -ENODEV;

	ret = smp_call_function_single(GRX500_WDT_CPU, grx500_wdt_running,
				       &running, 1);
	if (ret)
		return ret;

	wdd->parent = &pdev->dev;
	watchdog_init_timeout(wdd, 0, &pdev->dev);
	watchdog_set_nowayout(wdd, nowayout);

	if (running) {
		ret = grx500_wdt_start(wdd);
		if (ret)
			return ret;
		set_bit(WDOG_HW_RUNNING, &wdd->status);
	}

	return devm_watchdog_register_device(&pdev->dev, wdd);
}

static const struct of_device_id grx500_wdt_match[] = {
	{ .compatible = "lantiq,grx500-gic-wdt" },
	{ /* sentinel */ }
};

static struct platform_driver grx500_wdt_driver = {
	.probe = grx500_wdt_probe,
	.driver = {
		.name = "grx500-wdt",
		.of_match_table = grx500_wdt_match,
		.suppress_bind_attrs = true,
	},
};
builtin_platform_driver(grx500_wdt_driver);
