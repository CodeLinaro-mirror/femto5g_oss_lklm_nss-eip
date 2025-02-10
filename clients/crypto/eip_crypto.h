/*
 * Copyright (c) 2022-2025, Qualcomm Innovation Center, Inc. All rights reserved.
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#ifndef __EIP_CRYPTO_H
#define __EIP_CRYPTO_H

#include <linux/completion.h>
#include <linux/debugfs.h>

#include <eip.h>
#include <linux/qcota.h>

#define EIP_CRYPTO_STATS_STR_LEN 20U
#define EIP_CRYPTO_STATS_MAX 16U

/*
 * eip_crypto_tfm_stats
 *	Common stats for all ciphers.
 */
struct eip_crypto_tfm_stats {
	uint64_t tx_reqs;		/* Total tx requests. */
	uint64_t tx_bytes;		/* Total tx bytes. */
	uint64_t tx_failures;		/* Total tx failures. */
	uint64_t rx_reqs;		/* Total rx requests. */
	uint64_t rx_bytes;		/* Total rx bytes. */
	uint64_t rx_failures;		/* Total rx failures. */
	uint64_t hw_err;		/* Hardware errors. */
	uint64_t invalid_key;		/* Invalid key error. */
	uint64_t mem_alloc_err;		/* Memory allocation error. */
	uint64_t tr_alloc_err;		/* TR allocation error. */
	uint64_t inactive_tfm;		/* TFM is inactive. */
	uint64_t invalid_len;		/* Invalid supported len. */
};

struct eip_crypto_ota_stats {
	uint64_t f8_req;
	uint64_t f8_req_err;
	uint64_t f9_req;
	uint64_t f9_req_err;
	uint64_t eea3_req;
	uint64_t eea3_req_err;
	uint64_t eia3_req;
	uint64_t eia3_req_err;
	uint64_t eea2_req;
	uint64_t eea2_req_err;
	uint64_t eia2_req;
	uint64_t eia2_req_err;
};

/*
 * ota_crypto_connection: ota connection context.
 */
struct ota_crypto_connection {
	struct list_head node;
	unsigned int signature;

	/* if ahash_tfm is NULL, connection is for skcipher_tfm */
	struct crypto_ahash *ahash_tfm;

	/* if skcipher_tfm is NULL, connection is for ahash_tfm  */
	struct crypto_skcipher *skcipher_tfm;
	atomic_t usage_count;		/* connection usage count. */
	unsigned int active;		/* connection state(active/inactive). */
	char key[OTA_KEY_LENGTH];
};

/*
 * eip_crypto_tfm_ctx
 *	Context per transformation.
 */
struct eip_crypto_tfm_ctx {
	struct list_head entry;		/* List of contexts. */
	void __rcu *tr;			/* Reference to TR. */
	atomic_t usage_count;		/* TFM usage count. */
	atomic_t active;		/* TFM state(active/inactive). */

	struct completion complete;	/* Completion object waiting for outstanding events.*/
	struct eip_crypto_tfm_stats __percpu *stats;	/* Statistics per transform record. */
};

/*
 * eip_crypto_tfm_head
 *	TFM list
 */
struct eip_crypto_tfm_head {
	struct list_head head;		/* List of TFM. */
	rwlock_t lock;			/* Lock for list operations. */
	atomic_t tfm_count;		/* Number of TFMs in use. */
};

/*
 * eip_crypto
 *	Global instance per crypto service (AEAD, SKCIPHER, AHASH).
 */
struct eip_crypto {
	struct eip_crypto_tfm_head tfms;	/* TFM list. */
	struct eip_crypto_tfm_stats __percpu *stats;
					/* Combined stats for all tfms .*/
	struct eip_ctx *dma_ctx;	/* DMA context of cipher. */

	struct completion complete;	/* Completion object for entire cipher. */
	struct dentry *root;		/* Debugfs entry per cipher. */
	struct eip_crypto_ota_stats ota_stats;	/* OTA Statistics */
	enum qce_ota_mode_enum ota_mode;	/* OTA mode - sync/async */
	/* Absolute execution time of hw ota algorithms */
	unsigned long long avg_ota_execution_time[OTA_MAX_QUEUE_SIZE];
};

extern int eip_crypto_aead_init(struct device_node *node);
extern void eip_crypto_aead_exit(struct device_node *node);
extern int eip_crypto_skcipher_init(struct device_node *node);
extern void eip_crypto_skcipher_exit(struct device_node *node);
extern int eip_crypto_ahash_init(struct device_node *node);
extern void eip_crypto_ahash_exit(struct device_node *node);
extern int eip_crypto_ota_init(struct device_node *node);
extern void eip_crypto_ota_exit(struct device_node *node);

/*
 * eip_crypto_tfm_add_tfmctx()
 *	Adds tfm to global tfm list.
 */
static inline void eip_crypto_add_tfmctx(struct eip_crypto *ctx, struct eip_crypto_tfm_ctx *tfm_ctx)
{
	struct list_head *entry = &tfm_ctx->entry;

	write_lock_bh(&ctx->tfms.lock);
	list_add(entry, &ctx->tfms.head);
	write_unlock_bh(&ctx->tfms.lock);

	/*
	 * Increment TFM count.
	 */
	atomic_inc(&ctx->tfms.tfm_count);
}

/*
 * eip_crypto_tfm_del_from_list()
 *	Removes tfm from global tfm list.
 */
static inline void eip_crypto_del_tfmctx(struct eip_crypto *ctx, struct eip_crypto_tfm_ctx *tfm_ctx)
{
	struct list_head *entry = &tfm_ctx->entry;

	write_lock_bh(&ctx->tfms.lock);
	list_del(entry);
	write_unlock_bh(&ctx->tfms.lock);

	/*
	 * Increment TFM count.
	 */
	atomic_dec(&ctx->tfms.tfm_count);
}

/*
 * eip_crypto_get_summary_stats()
 *	Generates summary of stats per CPU.
 */
void eip_crypto_get_summary_stats(struct eip_crypto_tfm_stats *tfm_stats, struct eip_crypto_tfm_stats *stats);


extern void skcipher_ota_request_set_crypt(
	struct skcipher_request *req,
	struct scatterlist *src,
	struct scatterlist *dst,
	unsigned int cryptlen,
	void *iv,
	uint32_t count,
	uint32_t direction,
	uint32_t bearer,
	uint32_t bits_last_byte);

extern void ahash_ota_request_set_crypt(
		struct ahash_request *req,
		struct scatterlist *src, u8 *result,
		unsigned int nbytes,
		uint32_t count,
		uint32_t direction,
		uint32_t fresh_bearer,
		uint32_t bits_last_byte);

extern int eip_ota_crypto_integrity(
	struct ota_crypto_connection *ota_conn,
	unsigned long req_id,
	char *key,
	struct scatterlist *src,
	u8 *hash_result,
	unsigned int blen,
	unsigned int count,
	unsigned char direction,
	unsigned int fresh_bearer,
	enum qce_ota_mode_enum ota_mode,
	void *priv_data);

extern int eip_ota_crypto_cipher(
	struct ota_crypto_connection *ota_conn,
	unsigned long req_id,
	char *key,
	struct scatterlist *src,
	struct scatterlist *dst,
	unsigned int blen,
	unsigned int count,
	unsigned char direction,
	unsigned char bearer,
	enum qce_ota_mode_enum ota_mode,
	void *priv_data);

extern int eip_crypto_ota_init_debugfs(struct eip_crypto *p);
extern void eip_crypto_ota_exit_debugfs(struct eip_crypto *p);
void eip_hex_dump(unsigned char *buf, unsigned int len);

extern char *snow_f8_driver;
extern char *zuc_eea3_driver;
extern char *snow_f9_driver;
extern char *zuc_eia3_driver;
extern char *aes_128_ctr_driver;
extern char *aes_128_cmac_driver;

extern bool eip_ota_crypto_print;

#define EIP_CRYPTO_LOG(fmt, ...) do { \
	if (eip_ota_crypto_print)\
		pr_info(fmt, ##__VA_ARGS__);\
} while (0)

#endif /* __EIP_CRYPTO_H */
