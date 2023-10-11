/*
 * Copyright (c) 2023, Qualcomm Innovation Center, Inc. All rights reserved.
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

#include <linux/crypto.h>
#include <linux/module.h>
#include <linux/init.h>
#include <linux/platform_device.h>
#include <linux/of.h>
#include <linux/crypto.h>
#include <linux/device.h>
#include <linux/cdev.h>
#include <linux/atomic.h>
#include <soc/qcom/socinfo.h>
#include <crypto/sha.h>
#include <crypto/hash.h>
#include <crypto/md5.h>
#include <crypto/algapi.h>
#include <crypto/internal/hash.h>
#include <crypto/internal/skcipher.h>
#include <crypto/aead.h>
#include <crypto/skcipher.h>
#include <linux/err.h>
#include <linux/fips.h>
#include <linux/once.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <crypto/rng.h>
#include <crypto/drbg.h>
#include <crypto/akcipher.h>
#include <crypto/kpp.h>
#include <linux/err.h>
#include <linux/fips.h>
#include <linux/once.h>
#include <linux/random.h>
#include <linux/scatterlist.h>
#include <linux/string.h>
#include <crypto/acompress.h>
#include <crypto/internal/simd.h>

#include <linux/completion.h>
#include <linux/mm.h>
#include <linux/highmem.h>
#include <linux/interrupt.h>
#include <linux/list.h>
#include <linux/kernel.h>
#include <linux/notifier.h>
#include <linux/rwsem.h>
#include <linux/slab.h>

#ifdef CONFIG_PREEMPT_RT
 #include <linux/spinlock_types.h>
#else
 #include <linux/rwlock_types.h>
#endif

#include <linux/qcota.h>

#include "eip_crypto.h"

static struct eip_crypto eip_ota_crypto;

char *snow_f8_driver = "eip-snow3g-f8";
char *zuc_eea3_driver = "eip-zuc-eea3";
char *snow_f9_driver = "eip-snow3g-f9";
char *zuc_eia3_driver = "eip-zuc-eia3";

#define QCOTA_SIG_CONN 0xdeadc0ff

#define QCOTA_DEV  "qcota0"
struct ota_dev_control {
	struct cdev cdev;
	int minor;
	unsigned int magic;
};


#define OTA_MAGIC 0x4f544143
static struct ota_dev_control qcota_dev = {
	.magic = OTA_MAGIC,
};

struct ota_control {
	struct list_head conn_head;
	struct ota_dev_control *pdev;
	rwlock_t conn_lock;
};
static long qcota_ioctl(struct file *file,
			unsigned int cmd, unsigned long arg);
static int qcota_open(struct inode *inode, struct file *file);
static int qcota_release(struct inode *inode, struct file *file);
static const struct file_operations qcota_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = qcota_ioctl,
	.open = qcota_open,
	.release = qcota_release,
};
static dev_t qcota_device_no;
static struct class *driver_class;
static struct device *class_dev;


static struct ota_dev_control *qcota_control(void)
{
	return &qcota_dev;
}

static int qcota_open(struct inode *inode, struct file *file)
{
	struct ota_dev_control *podev;
	struct ota_control *pfile;

	podev = qcota_control();
	if (podev == NULL) {
		pr_err("%s: no such device %d\n", __func__,
					MINOR(inode->i_rdev));
		return -ENOENT;
	}
	pfile = kzalloc(sizeof(*pfile), GFP_KERNEL);
	if (unlikely(!pfile))
		return -ENOENT;
	pfile->pdev = podev;
	file->private_data = pfile;
	INIT_LIST_HEAD(&pfile->conn_head);
	rwlock_init(&pfile->conn_lock);
	return 0;
}

#define OTA_CONN_RELEASE_SLEEP_MS 1

static int qcota_release(struct inode *inode, struct file *file)
{
	struct ota_dev_control *podev;
	struct ota_control *pfile;
	int ret = 0;
	struct ota_crypto_connection *pconn;

	pfile = file->private_data;
	if (!pfile)
		return  -ENOENT;
	podev = pfile->pdev;
	if (podev != NULL && podev->magic != OTA_MAGIC) {
		pr_err("%s: invalid handle %pK\n", __func__, podev);
		ret =  -ENOENT;
	}

	write_lock_bh(&pfile->conn_lock);
	for (; !list_empty(&pfile->conn_head);) {
		unsigned int usage;

		pconn = list_first_entry(&pfile->conn_head,
				struct ota_crypto_connection, node);
		pconn->active = 0;
		smp_mb(); /* make it visible to all CPU */

		usage = atomic_read(&pconn->usage_count);

		list_del(&pconn->node);
		write_unlock_bh(&pfile->conn_lock);

		if (usage) {
			msleep(OTA_CONN_RELEASE_SLEEP_MS);

			usage = atomic_read(&pconn->usage_count);

			if (usage) {
				pr_err("can not release conn after %d ms, usage %d\n",
					OTA_CONN_RELEASE_SLEEP_MS, usage);
				goto next;
			}
		}
		if (pconn->ahash_tfm)
			crypto_free_ahash(pconn->ahash_tfm);
		else if (pconn->skcipher_tfm)
			crypto_free_skcipher(pconn->skcipher_tfm);
		kfree(pconn);
next:
		write_lock_bh(&pfile->conn_lock);
	}
	write_unlock_bh(&pfile->conn_lock);

	file->private_data = NULL;
	kfree(pfile);
	return ret;
}

static int qcota_ioctl_f8_req(struct file *file, unsigned int cmd,
					unsigned long arg)
{
	struct ota_control *pfile;
	struct qce_f8_req req;
	unsigned int total;
	uint8_t *user_src, *user_dst;
	uint8_t *k_buf = NULL;
	uint8_t *k_buf_dst = NULL;
	int ret = 0;
	char remain_byte;
	char bitmask;
	int i;
	struct scatterlist src, dst;
	struct ota_crypto_connection *conn_id;

	pfile = file->private_data;
	if (!pfile)
		return -ENOENT;
	if (copy_from_user(&req, (void __user *)arg,
				sizeof(struct qce_f8_req)))
		return -EFAULT;
	conn_id = req.conn_id;

	if (!conn_id || !virt_addr_valid(conn_id) ||
		conn_id->signature != QCOTA_SIG_CONN ||
		!conn_id->skcipher_tfm || !conn_id->active)
		return -ENOENT;
	total = req.data_len;
	user_src = req.data_in;
	user_dst = req.data_out;

	if (!total || !user_src || !user_dst)
		return 0;
	k_buf = kmalloc(total, GFP_KERNEL);
	if (k_buf == NULL) {
		ret =  -ENOMEM;
		goto out;
	}
	k_buf_dst = kmalloc(total, GFP_KERNEL);
	if (k_buf_dst == NULL) {
		ret =  -ENOMEM;
		goto out;
	}
	/* k_buf returned from kmalloc should be cache line aligned */
	if (copy_from_user(k_buf, (void __user *)user_src, total)) {
		ret =  -EFAULT;
		goto out;
	}

	atomic_inc(&conn_id->usage_count);

	sg_init_one(&src, k_buf, total);
	sg_init_one(&dst, k_buf_dst, total);
	ret = eip_ota_crypto_cipher(
			conn_id,
			req.ckey,
			&src,
			&dst,
			(total * 8) -
				((req.last_bits) ? (8 - req.last_bits) : 0),
			req.count_c,
			req.direction,
			req.bearer);
	atomic_dec(&conn_id->usage_count);

	if (req.last_bits) {
		remain_byte = k_buf_dst[total - 1];
		bitmask = 0;
		for (i = 0; i < req.last_bits; i++)
			bitmask |= 1 << (7 - i);
		k_buf_dst[total - 1] = remain_byte & bitmask;
	}
	if (!ret && copy_to_user(user_dst, k_buf_dst, total))
		ret = EFAULT;
out:
	kfree(k_buf);
	kfree(k_buf_dst);
	return ret;
}

static int qcota_ioctl_f9_req(struct file *file, unsigned int cmd,
					unsigned long arg)
{
	struct ota_control *pfile;
	struct qce_f9_req req;
	struct scatterlist src;
	unsigned int msize;
	uint8_t *user_src;
	uint8_t *user_mac_i;
	uint8_t *k_buf = NULL;
	u8 result[OTA_MAC_SIZE + 16];
	int ret;
	struct ota_crypto_connection *conn_id;

	pfile = file->private_data;
	if (!pfile)
		return -ENOENT;
	if (!arg)
		return -EINVAL;
	if (copy_from_user(&req, (void __user *)arg,
			sizeof(struct qce_f9_req)))
		return -EFAULT;
	msize = req.msize;
	user_src = req.message;
	conn_id = req.conn_id;
	user_mac_i = ((char *)arg) +
		offsetof(struct qce_f9_req, mac_i);

	if (!conn_id || !virt_addr_valid(conn_id) ||
		conn_id->signature != QCOTA_SIG_CONN ||
			!conn_id->ahash_tfm || !conn_id->active)
		return -ENOENT;
	if (!msize)
		return -EINVAL;
	if (!user_src)
		return -EFAULT;
	k_buf = kmalloc(msize, GFP_KERNEL);
	if (k_buf == NULL)
		return -ENOMEM;
	if (copy_from_user(k_buf, (void __user *)user_src,
				msize)) {
		ret =  -EFAULT;
		goto out;
	}
	sg_init_one(&src, k_buf, msize);

	atomic_inc(&conn_id->usage_count);

	ret = eip_ota_crypto_integrity(
			conn_id,
			req.ikey,
			&src,
			result,
			(msize * 8) -
				((req.last_bits) ? (8 - req.last_bits) : 0),
			req.count_i,
			req.direction,
			req.fresh_bearer);

	atomic_dec(&conn_id->usage_count);

	if (!ret && copy_to_user(user_mac_i, result, OTA_MAC_SIZE))
		ret = -EFAULT;
out:
	kfree(k_buf);
	return ret;
}

static int qcota_ioctl_connection(struct file *file, unsigned int cmd,
					unsigned long arg)
{
	struct ota_control *pfile;
	char *driver;
	struct ota_crypto_connection *p;
	int ret = 0;
	void **pconn_id;
	void *close_conn_id;
	bool found = false;
	enum qce_ota_algo_enum alg;
	struct qce_ota_open_conn_req req;

	pfile = file->private_data;
	if (!pfile)
		return -ENOENT;
	switch (cmd) {
	case QCOTA_OPEN_EEA:
	case QCOTA_OPEN_EIA:

		if (copy_from_user(&req, (void __user *)arg,
				sizeof(struct qce_ota_open_conn_req)))
			return -EFAULT;
		pconn_id = (void **) ((char *)arg +
			offsetof(struct  qce_ota_open_conn_req, conn_id));
		alg = req.alg;
		if (cmd == QCOTA_OPEN_EEA && alg == QCE_OTA_ALGO_SNOW3G)
			driver = snow_f8_driver;
		else if (cmd == QCOTA_OPEN_EEA && alg == QCE_OTA_ALGO_ZUC)
			driver = zuc_eea3_driver;
		else if (cmd == QCOTA_OPEN_EIA && alg == QCE_OTA_ALGO_SNOW3G)
			driver = snow_f9_driver;
		else if (cmd == QCOTA_OPEN_EIA && alg == QCE_OTA_ALGO_ZUC)
			driver = zuc_eia3_driver;
		else
			return -ENODEV;

		p = kzalloc(sizeof(struct ota_crypto_connection), GFP_KERNEL);
		if (!p)
			return -ENOMEM;
		if (cmd == QCOTA_OPEN_EEA) {
			p->skcipher_tfm = crypto_alloc_skcipher(driver, 0, 0);
			if (IS_ERR(p->skcipher_tfm)) {
				ret = -ENODEV;
				kfree(p);
			}
		} else {
			p->ahash_tfm = crypto_alloc_ahash(driver, 0, 0);
			if (IS_ERR(p->ahash_tfm)) {
				ret = -ENODEV;
				kfree(p);
				goto out;
			}
		}
		if (copy_to_user(pconn_id, &p, sizeof(void *))) {
			if (cmd == QCOTA_OPEN_EEA)
				crypto_free_skcipher(p->skcipher_tfm);
			else
				crypto_free_ahash(p->ahash_tfm);
			ret = -EFAULT;
			kfree(p);
			goto out;
		}

		p->signature = QCOTA_SIG_CONN;
		p->active =  1;
		atomic_set(&p->usage_count, 0);

		smp_mb(); /* make it visible to all CPU */

		write_lock_bh(&pfile->conn_lock);
		list_add(&p->node, &pfile->conn_head);
		write_unlock_bh(&pfile->conn_lock);

		ret = 0;
		break;

	case QCOTA_CLOSE_OTA_CONN:

		if (copy_from_user(&close_conn_id, (void __user *)arg,
				sizeof(void *)))
			return -EFAULT;

		if (!close_conn_id || !virt_addr_valid(close_conn_id) ||
			((struct ota_crypto_connection *)
				close_conn_id)->signature != QCOTA_SIG_CONN)
			return -ENOENT;

		write_lock_bh(&pfile->conn_lock);
		list_for_each_entry(p, &pfile->conn_head, node) {
			if (p == (struct ota_crypto_connection *)
							close_conn_id) {
				found = true;
				break;
			};
		};
		if (found) {
			unsigned int usage;

			p->active = 0;
			smp_mb(); /* make it visible to all CPU */
			list_del(&p->node);
			write_unlock_bh(&pfile->conn_lock);

			usage = atomic_read(&p->usage_count);

			if (usage) {
				msleep(OTA_CONN_RELEASE_SLEEP_MS);

				usage = atomic_read(&p->usage_count);

				if (usage) {
					pr_err("can not release "
						"conn after %d ms,"
						" usage %d\n",
						OTA_CONN_RELEASE_SLEEP_MS,
						usage);
					return -EBUSY;
				}
			}
			if (p->ahash_tfm)
				crypto_free_ahash(p->ahash_tfm);
			else if (p->skcipher_tfm)
				crypto_free_skcipher(p->skcipher_tfm);
			kfree(p);
			ret =  0;
		} else {
			write_unlock_bh(&pfile->conn_lock);
			ret =  -ENOENT;
		}
		break;

	default:
		ret =  -ENOTSUPP;
	}
out:
	return ret;
}

static long qcota_ioctl(struct file *file,
	unsigned int cmd, unsigned long arg)
{
	int ret = -EINVAL;

	if (!file || !arg)
		return ret;

	switch (cmd) {
	case QCOTA_F8_REQ:
		ret = qcota_ioctl_f8_req(file, cmd, arg);
		break;
	case QCOTA_F9_REQ:
		ret = qcota_ioctl_f9_req(file, cmd, arg);
		break;
	case QCOTA_OPEN_EEA:
	case QCOTA_OPEN_EIA:
	case QCOTA_CLOSE_OTA_CONN:
		ret = qcota_ioctl_connection(file, cmd, arg);
		break;
	default:
		break;
	}
	return ret;
}

static int qcota_init(void)
{
	int rc = 0;
	struct ota_dev_control *podev;

	podev = &qcota_dev;

	rc = alloc_chrdev_region(&qcota_device_no, 0, 1, QCOTA_DEV);
	if (rc < 0) {
		pr_err("alloc_chrdev_region failed %d\n", rc);
		return rc;
	}
	driver_class = class_create(THIS_MODULE, QCOTA_DEV);
	if (IS_ERR(driver_class)) {
		rc = -ENOMEM;
		pr_err("class_create failed %d\n", rc);
		goto exit_unreg_chrdev_region;
	}
	class_dev = device_create(driver_class, NULL, qcota_device_no, NULL,
					QCOTA_DEV);
	if (IS_ERR(class_dev)) {
		pr_err("class_device_create failed %d\n", rc);
		rc = -ENOMEM;
		goto exit_destroy_class;
	}

	cdev_init(&podev->cdev, &qcota_fops);
	podev->cdev.owner = THIS_MODULE;
	rc = cdev_add(&podev->cdev, MKDEV(MAJOR(qcota_device_no), 0), 1);
	if (rc < 0) {
		pr_err("cdev_add failed %d\n", rc);
		goto exit_destroy_device;
	}
	podev->minor = 0;
	return 0;

exit_destroy_device:
	device_destroy(driver_class, qcota_device_no);
exit_destroy_class:
	class_destroy(driver_class);
exit_unreg_chrdev_region:
	unregister_chrdev_region(qcota_device_no, 1);
	return rc;
}

static int qcota_remove(void)
{
	struct ota_dev_control *podev = &qcota_dev;


	cdev_del(&podev->cdev);
	device_destroy(driver_class, qcota_device_no);
	class_destroy(driver_class);
	unregister_chrdev_region(qcota_device_no, 1);
	return 0;
}

int eip_ota_crypto_integrity(
	struct ota_crypto_connection *conn,
	char *key,
	struct scatterlist *src,
	u8 *hash_result,
	unsigned int blen,
	unsigned int count,
	unsigned char direction,
	unsigned int fresh_bearer)
{
	struct crypto_ahash *tfm = conn->ahash_tfm;
	struct ahash_request *req = NULL;
	DECLARE_CRYPTO_WAIT(wait);
	const u32 req_flags = CRYPTO_TFM_REQ_MAY_BACKLOG |
			CRYPTO_TFM_REQ_MAY_SLEEP;
	int ret = 0;
	unsigned int psize  = (blen + 7) / 8;
	char *driver;
	bool snow3g;
	struct eip_crypto_ahash_req_ctx *rctx;

	driver = (char *)crypto_tfm_alg_driver_name(
			crypto_ahash_tfm(tfm));
	snow3g = strstr(driver, snow_f9_driver);
	if (snow3g)
		eip_ota_crypto.ota_stats.f9_req++;
	else
		eip_ota_crypto.ota_stats.eia3_req++;
	req = ahash_request_alloc(tfm, GFP_KERNEL);
	if (!req) {
		pr_err("alg: hash: failed to allocate request for %s\n",
			driver);
		ret = -ENOMEM;
		goto out;
	}
	if (memcmp(key, conn->key, OTA_KEY_LENGTH))
		ret = crypto_ahash_setkey(tfm, key, OTA_KEY_LENGTH);
	if (ret) {
		pr_err("ahash: %s setkey failed. err %d\n", driver, ret);
		goto out;
	}
	memcpy(conn->key, key, OTA_KEY_LENGTH);

	ahash_request_set_callback(req, req_flags, crypto_req_done,
					&wait);
	ahash_ota_request_set_crypt(req, src, hash_result, psize,
		count, direction, fresh_bearer, blen % 8);
	ret = crypto_ahash_digest(req);
	if (ret != -EINPROGRESS) {
		pr_warn("crypto_ahash_digest failed, err %d\n", ret);
		goto out;
	}
	ret = crypto_wait_req(ret, &wait);
	rctx = ahash_request_ctx(req);
	if (!ret)
		ret = rctx->ahash_op_err;
out:
	if (req)
		ahash_request_free(req);
	if (ret) {
		if (snow3g)
			eip_ota_crypto.ota_stats.f9_req_err++;
		else
			eip_ota_crypto.ota_stats.eia3_req_err++;
	}
	return ret;
}

int eip_ota_crypto_cipher(
	struct ota_crypto_connection *conn,
	char *key,
	struct scatterlist *src,
	struct scatterlist *dst,
	unsigned int blen,
	unsigned int count,
	unsigned char direction,
	unsigned char bearer)
{
	struct crypto_skcipher *tfm = conn->skcipher_tfm;
	struct skcipher_request *req = NULL;
	DECLARE_CRYPTO_WAIT(wait);
	int ret = 0;
	char *driver = (char *)crypto_tfm_alg_driver_name(
			crypto_skcipher_tfm(tfm));
	const u32 req_flags = CRYPTO_TFM_REQ_MAY_BACKLOG |
			CRYPTO_TFM_REQ_MAY_SLEEP;
	unsigned int len = (blen + 7) / 8;
	bool snow3g;

	snow3g = strstr(driver, snow_f8_driver);
	if (snow3g)
		eip_ota_crypto.ota_stats.f8_req++;
	else
		eip_ota_crypto.ota_stats.eea3_req++;
	req = skcipher_request_alloc(tfm, GFP_KERNEL);
	if (!req) {
		pr_err("alg: skcipher: failed to allocate request for %s\n",
			driver);
		ret = -ENOMEM;
		goto out;
	}
	if (memcmp(key, conn->key, OTA_KEY_LENGTH))
		ret =  crypto_skcipher_setkey(tfm, key, OTA_KEY_LENGTH);
	if (ret) {
		pr_err("ahash: %s setkey failed. err %d\n", driver, ret);
		goto out;
	}
	memcpy(conn->key, key, OTA_KEY_LENGTH);

	skcipher_request_set_callback(req, req_flags, crypto_req_done, &wait);

	skcipher_ota_request_set_crypt(req, src, dst,
		len, NULL, count, direction, bearer, blen % 8);

	ret = crypto_skcipher_encrypt(req);
	if (ret != -EINPROGRESS) {
		pr_warn("after skcipher_request_set_crypt failed, err %d\n",
				ret);
		goto out;
	}
	ret = crypto_wait_req(ret, &wait);
out:
	if (req)
		skcipher_request_free(req);
	if (ret) {
		if (snow3g)
			eip_ota_crypto.ota_stats.f8_req_err++;
		else
			eip_ota_crypto.ota_stats.eea3_req_err++;
	}
	return ret;
}


int eip_crypto_ota_init(struct device_node *node)
{
	int ret;

	ret = eip_crypto_ota_init_debugfs(&eip_ota_crypto);
	if (ret)
		return ret;
	ret = qcota_init();
	if (ret)
		eip_crypto_ota_exit_debugfs(&eip_ota_crypto);
	return ret;
}

void eip_crypto_ota_exit(struct device_node *node)
{
	qcota_remove();
	eip_crypto_ota_exit_debugfs(&eip_ota_crypto);
}
