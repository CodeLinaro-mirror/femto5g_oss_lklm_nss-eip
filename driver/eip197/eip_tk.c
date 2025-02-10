/*
 * Copyright (c) 2022-2025 Qualcomm Innovation Center, Inc. All rights reserved.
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

#include <linux/version.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <crypto/gcm.h>
#include <crypto/aes.h>
#include <crypto/internal/skcipher.h>
#include "eip_priv.h"

/*
 * eip_tk_encauth_gcm_cmn()
 *	Fill encryption and GHASH token instructions for outbound traffic
 */
static inline uint8_t eip_tk_encauth_gcm_cmn(uint32_t *tk_word, uint8_t auth_len, uint8_t skip_len,
		uint16_t data_len, uint8_t digest_len, uint32_t *tk_hdr)
{
	uint32_t *inst  = tk_word;
	uint16_t crypt_len = data_len - auth_len - skip_len;

	/*
	 * Fill instructions.
	 */
	*inst++ = EIP_TK_INST_GCM_HMAC | auth_len;		/* pure hash */
	*inst++ = EIP_TK_INST_BYPASS | skip_len;		/* Bypass data */
	*inst++ = EIP_TK_INST_DEL_DATA | (auth_len + skip_len);	/* Remove y0 */
	*inst++ = EIP_TK_INST_ADD_DATA | AES_BLOCK_SIZE;	/* Hash + enc + store */
	*inst++ = EIP_TK_INST_ENC_GCM | crypt_len;		/* Hash + enc + store */
	*inst++ = EIP_TK_INST_NOPAD_ENC_HMAC;			/* Don't pad */
	*inst++ = EIP_TK_INST_HMAC_ADD | digest_len;		/* insert hash */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | data_len);

	return (inst - tk_word);
}

/*
 * eip_tk_authdec_gcm_cmn()
 *	Fill decryption and GHASH token instructions for inbound traffic
 */
static inline uint8_t eip_tk_authdec_gcm_cmn(uint32_t *tk_word, uint8_t auth_len, uint8_t skip_len,
		uint16_t data_len, uint8_t digest_len, uint32_t *tk_hdr)
{
	uint32_t *inst = tk_word;
	uint16_t crypt_len = data_len - auth_len - skip_len - digest_len;

	/*
	 * Fill instructions.
	 */
	*inst++ = EIP_TK_INST_GCM_HMAC | auth_len;		/* pure hash */
	*inst++ = EIP_TK_INST_BYPASS | skip_len;		/* Bypass data */
	*inst++ = EIP_TK_INST_DEL_DATA | (auth_len + skip_len);	/* Remove Y0 */
	*inst++ = EIP_TK_INST_ADD_DATA | AES_BLOCK_SIZE;	/* enc + hash */
	*inst++ = EIP_TK_INST_HMAC_DEC | crypt_len;		/* hash + dec */
	*inst++ = EIP_TK_INST_HMAC_GET | digest_len;		/* Fetch hash/pad */
	*inst++ = EIP_TK_INST_HMAC_CHK | digest_len;		/* Verify hash */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_INBOUND | data_len);

	return (inst - tk_word);
}

/*
 * eip_tk_enc_3des()
 *     Fill encryption tokens.
 */
uint8_t eip_tk_enc_3des(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];

	/*
	 * Fill encryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_ENC | req->cryptlen;	/* Encrypt data */
	*tk_word++ = EIP_TK_INST_PAD_ENC;		/* Padding before encrypt */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV8;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_enc_3des);

/*
 * eip_tk_ota_aes_enc()
 *	Fill encryption tokens.
 */
uint8_t eip_tk_ota_aes_enc(struct eip_tk *tk, struct eip_tr *tr,
	eip_req_t eip_req, uint32_t *cmd_tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	struct eip_crypto_skcipher_req_ctx *rctx = skcipher_request_ctx(req);
	uint32_t *tk_word = tk->words;
	uint32_t iv_word0;
	uint32_t iv_word1;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	iv_word0 = rctx->count;
	iv_word0 =
		(iv_word0 & 0xff000000) >> 24 |
		(iv_word0 & 0xff0000) >> 8 |
		(iv_word0 & 0xff00) << 8 |
		(iv_word0 & 0xff) << 24;

	iv_word1 = (rctx->bearer & 0x1f) << 3 | (rctx->direction & 0x1) << 2;
	*tk_word++ = iv_word0;
	*tk_word++ = iv_word1;
	*tk_word++ = 0;
	*tk_word++ = 0;

	/*
	 * Fill encryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_ENC_ZERO_PAD |
		req->cryptlen; /* Encrypt data */
	*tk_word++ = EIP_TK_INST_PAD_ENC; /* Padding before encrypt */

	/*
	 * Fill token header.
	 */
	*cmd_tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16; /* all IV in token */
	*cmd_tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_ota_aes_enc);

/*
 * eip_tk_ota_aes_dec()
 *	Fill encryption tokens.
 */
uint8_t eip_tk_ota_aes_dec(struct eip_tk *tk, struct eip_tr *tr,
		eip_req_t eip_req, uint32_t *cmd_tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	struct eip_crypto_skcipher_req_ctx *rctx = skcipher_request_ctx(req);
	uint32_t *tk_word = tk->words;
	uint32_t iv_word0;
	uint32_t iv_word1;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_DEC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	iv_word0 = rctx->count;
	iv_word0 =
		(iv_word0 & 0xff000000) >> 24 |
		(iv_word0 & 0xff0000) >> 8 |
		(iv_word0 & 0xff00) << 8 |
		(iv_word0 & 0xff) << 24;

	iv_word1 = (rctx->bearer & 0x1f) << 3 | (rctx->direction & 0x1) << 2;
	*tk_word++ = iv_word0;
	*tk_word++ = iv_word1;
	*tk_word++ = 0;
	*tk_word++ = 0;

	/*
	 * Fill encryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_ENC_ZERO_PAD |
		req->cryptlen;	/* Encrypt data */
	*tk_word++ = EIP_TK_INST_PAD_ENC;	/* Padding before encrypt */

	/*
	 * Fill token header.
	 */
	*cmd_tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*cmd_tk_hdr |= (EIP_HW_TOKEN_HDR_INBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_ota_aes_dec);

/*
 * eip_tk_ota_efill()
 *     Fill encryption tokens.
 */
uint8_t eip_tk_ota_efill(struct eip_tk *tk, struct eip_tr *tr,
				eip_req_t eip_req, uint32_t *cmd_tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	struct eip_crypto_skcipher_req_ctx *rctx = skcipher_request_ctx(req);
	uint32_t *tk_word = tk->words;
	uint32_t iv_word0;
	uint32_t iv_word1;
	int i;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	iv_word0 = rctx->count;
	iv_word0 =
		(iv_word0 & 0xff000000) >> 24 |
		(iv_word0 & 0xff0000) >> 8 |
		(iv_word0 & 0xff00) << 8 |
		(iv_word0 & 0xff) << 24;

	iv_word1 = (rctx->bearer & 0x1f) << 3 | (rctx->direction & 0x1) << 2;
	*tk_word++ = iv_word0;
	*tk_word++ = iv_word1;
	*tk_word++ = iv_word0;
	*tk_word++ = iv_word1;

	/*
	 * Fill encryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_BYPASS | 0;
	*tk_word++ = EIP_TK_INST_OTA_ENC | req->cryptlen; /* OTA Encrypt data */

	/*
	 * Fill token header.
	 */
	*cmd_tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*cmd_tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | req->cryptlen);

	EIP_CRYPTO_DRV_LOG("%s tk addr 0x%p\n", __func__, tk->words);
	/*
	 * Total token words.
	 */

	for (i = 0; i < tk_word - tk->words; i++)
		EIP_CRYPTO_DRV_LOG("tk word %d 0x%08x\n", i, *(tk->words + i));
	EIP_CRYPTO_DRV_LOG("command token header 0x%08x\n", *(cmd_tk_hdr));

	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_ota_efill);

/*
 * eip_tk_dec_3des()
 *     Fill decryption tokens.
 */
uint8_t eip_tk_dec_3des(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_DEC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];

	/*
	 * Fill decryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_DEC | req->cryptlen;	/* Decrypt data */
	*tk_word++ = EIP_TK_INST_DEC_CHK_PAD;		/* Check padding */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV8;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_INBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_dec_3des);

/*
 * eip_tk_enc()
 *	Fill encryption tokens.
 */
uint8_t eip_tk_enc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = iv_word[2];
	*tk_word++ = iv_word[3];

	/*
	 * Fill encryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_ENC | req->cryptlen;	/* Encrypt data */
	*tk_word++ = EIP_TK_INST_PAD_ENC;		/* Padding before encrypt */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_enc);

/*
 * eip_tk_dec()
 *	Fill decryption tokens.
 */
uint8_t eip_tk_dec(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_DEC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = iv_word[2];
	*tk_word++ = iv_word[3];

	/*
	 * Fill decryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_DEC | req->cryptlen;	/* Decrypt data */
	*tk_word++ = EIP_TK_INST_DEC_CHK_PAD;		/* Check padding */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_INBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_dec);

/*
 * eip_tk_enc_ctr_rfc()
 *	Fill encryption tokens.
 */
uint8_t eip_tk_enc_ctr_rfc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here from cached nonce during setkey.
	 * Byte[0]: nonce from key.
	 * Byte[1]: IV[0] from request.
	 * Byte[2]: IV[1] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = tr->nonce;
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill encryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_ENC | req->cryptlen;	/* Encrypt data */
	*tk_word++ = EIP_TK_INST_PAD_ENC;		/* Padding */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_enc_ctr_rfc);

/*
 * eip_tk_dec_ctr_rfc()
 *	Fill decryption tokens.
 */
uint8_t eip_tk_dec_ctr_rfc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct skcipher_request *req = eip_req2skcipher_request(eip_req);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_DEC;
	*tk_word++ = tr->ctrl_words[1];


	/*
	 * We construct IV here from cached nonce during setkey.
	 * Byte[0]: nonce from key.
	 * Byte[1]: IV[0] from request.
	 * Byte[2]: IV[1] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = tr->nonce;
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill decryption instructions.
	 */
	*tk_word++ = EIP_TK_INST_DEC | req->cryptlen;	/* Decrypt data */
	*tk_word++ = EIP_TK_INST_DEC_CHK_PAD;		/* Check padding */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_INBOUND | req->cryptlen);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_dec_ctr_rfc);

/*
 * eip_tk_auth()
 *	Fill auth tokens.
 */
uint8_t eip_tk_auth(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct ahash_request *req = eip_req2ahash_request(eip_req);
	struct crypto_ahash *tfm = crypto_ahash_reqtfm(req);
	unsigned int hmac_len = crypto_ahash_digestsize(tfm);
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_HMAC_ADD;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * Fill the instructions.
	 */
	*tk_word++ = EIP_TK_INST_HASH | req->nbytes;	/* Generate hash. */
	*tk_word++ = EIP_TK_INST_HMAC_ADD | hmac_len;	/* Fetch hash. */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_CMN;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | req->nbytes);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_auth);

/*
 * eip_tk_auth(_cmac)
 *	Fill auth tokens.
 */
uint8_t eip_tk_auth_ota_aes_cmac(struct eip_tk *tk, struct eip_tr *tr,
		eip_req_t eip_req, uint32_t *cmd_tk_hdr)
{
	struct ahash_request *req = eip_req2ahash_request(eip_req);
	uint32_t *tk_word = tk->words;
	uint32_t data0;
	uint32_t data1;
	uint16_t data_len = 8; /* length of data0 + data1 */
	struct eip_crypto_ahash_req_ctx *rctx = ahash_request_ctx(req);

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0];
	*tk_word++ = tr->ctrl_words[1];

	data0 = rctx->count;
	data0 =
		(data0 & 0xff000000) >> 24 |
		(data0 & 0xff0000) >> 8 |
		(data0 & 0xff00) << 8 |
		(data0 & 0xff) << 24;

	data1 = (rctx->fresh_bearer & 0x1f) << 3 | (rctx->direction & 0x1) << 2;

	/* Additional instruction. */
	*tk_word++ = EIP_TK_INST_ADD_DATA_FROM_TK | data_len;
	*tk_word++ = data0;
	*tk_word++ = data1;

	/* Generate hash. */
	*tk_word++ = EIP_TK_INST_OTA_HASH | (req->nbytes);

	*tk_word++ = EIP_TK_INST_HMAC_ADD | OTA_MAC_LENGTH;/* Fetch hash. */

	/*
	 * Fill token header.
	 */
	*cmd_tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_CMN;
	*cmd_tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | (req->nbytes));

	EIP_CRYPTO_DRV_LOG("%s tk addr 0x%p cmd_tk_hdr 0x%x\n", __func__,
		tk->words, *cmd_tk_hdr);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_auth_ota_aes_cmac);

/*
 * eip_tk_auth(_ota)
 *	Fill auth tokens.
 */
uint8_t eip_tk_auth_ota(struct eip_tk *tk, struct eip_tr *tr,
		eip_req_t eip_req, uint32_t *cmd_tk_hdr)
{
	struct ahash_request *req = eip_req2ahash_request(eip_req);
	uint32_t *tk_word = tk->words;
	uint32_t iv_word0;
	uint32_t iv_word1;
	struct eip_crypto_ahash_req_ctx *rctx = ahash_request_ctx(req);
	int i;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0];
	tr->ctrl_words[1] |= (rctx->direction & 0x1) << 18;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * Fill the instructions.
	 */

	iv_word0 = rctx->count;
	iv_word0 =
		(iv_word0 & 0xff000000) >> 24 |
		(iv_word0 & 0xff0000) >> 8 |
		(iv_word0 & 0xff00) << 8 |
		(iv_word0 & 0xff) << 24;

	if ((tr->ctrl_words[0] & (0xf << 23)) == EIP_HW_CTX_ALGO_SNOW3G_F9) {
		iv_word1 =
			(rctx->fresh_bearer & 0xff000000) >> 24 |
			(rctx->fresh_bearer & 0xff0000) >> 8 |
			(rctx->fresh_bearer & 0xff00) << 8 |
			(rctx->fresh_bearer & 0xff) << 24;
	} else {
		iv_word1 = (rctx->fresh_bearer & 0x1f) << 3;
	}

	*tk_word++ = rctx->bits_last_byte;
	*tk_word++ = EIP_TX_INST_OTA_INS_CTX | 16;
	*tk_word++ = iv_word0;
	*tk_word++ = iv_word1;
	*tk_word++ = iv_word0;
	*tk_word++ = iv_word1;

	/* *tk_word++ = EIP_TK_INST_BYPASS | (req->nbytes & 0xffff); */

	/* Generate hash. */
	*tk_word++ = EIP_TK_INST_OTA_HASH | req->nbytes;

	*tk_word++ = EIP_TK_INST_HMAC_ADD | OTA_MAC_LENGTH;/* Fetch hash. */

	/*
	 * Fill token header.
	 */
	*cmd_tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_CMN | EIP_HW_TOKEN_HDR_UBIT;
	*cmd_tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | req->nbytes);

	EIP_CRYPTO_DRV_LOG("%s tk addr 0x%p cmd_tk_hdr 0x%x\n", __func__,
						tk->words, *cmd_tk_hdr);

	/*
	 * Total token words.
	 */
	if (!eip_ota_crypto_print)
		goto out;
	for (i = 0; i < tk_word - tk->words; i++)
		pr_info("tk word [%02d] 0x%08x\n", i, *(tk->words + i));
	pr_info("command token header 0x%08x\n", *(cmd_tk_hdr));

out:
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_auth_ota);

/*
 * eip_tk_encauth_cbc()
 *	Fill tokens for AEAD outbound traffic.
 */
uint8_t eip_tk_encauth_cbc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t auth_len = req->assoclen;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC_HMAC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = iv_word[2];
	*tk_word++ = iv_word[3];

	/*
	 * Fill the instructions.
	 */
	*tk_word++ = EIP_TK_INST_HMAC | auth_len;			/* Pure hash. */
	*tk_word++ = EIP_TK_INST_ENC_HMAC | (data_len - auth_len);	/* Encryption + Hash. */
	*tk_word++ = EIP_TK_INST_NOPAD_ENC_HMAC;			/* Don't pad before enc + hash.*/
	*tk_word++ = EIP_TK_INST_HMAC_ADD | digest_len;			/* Insert generated hash.*/

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | data_len);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_encauth_cbc);

/*
 * eip_tk_authdec_cbc()
 *	Fill tokens for AEAD inbound traffic.
 */
uint8_t eip_tk_authdec_cbc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t auth_len = req->assoclen;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_HMAC_DEC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = iv_word[2];
	*tk_word++ = iv_word[3];

	/*
	 * Fill instructions.
	 */
	*tk_word++ = EIP_TK_INST_HMAC | auth_len;					/* Pure hash */
	*tk_word++ = EIP_TK_INST_HMAC_DEC | (data_len - auth_len - digest_len);		/* Perform hash before decryption. */
	*tk_word++ = EIP_TK_INST_HMAC_GET | digest_len;					/* Fetch hash/pad */
	*tk_word++ = EIP_TK_INST_HMAC_CHK | digest_len;					/* Verify hash */

	/*
	 * Fill token control data.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_INBOUND | data_len);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_authdec_cbc);

/*
 * eip_tk_encauth_ctr_rfc()
 *	Fill tokens for AEAD outbound traffic.
 */
uint8_t eip_tk_encauth_ctr_rfc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t auth_len = req->assoclen;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC_HMAC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here from cached nonce during setkey.
	 * Byte[0]: nonce from key.
	 * Byte[1]: IV[0] from request.
	 * Byte[2]: IV[1] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = tr->nonce;
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill the encryption and hmac instructions.
	 */
	*tk_word++ = EIP_TK_INST_HMAC | auth_len;			/* Pure hash */
	*tk_word++ = EIP_TK_INST_ENC_HMAC | (data_len - auth_len);	/* Encryption + Hash */
	*tk_word++ = EIP_TK_INST_NOPAD_ENC_HMAC;			/* Don't do padding */
	*tk_word++ = EIP_TK_INST_HMAC_ADD | digest_len;			/* Insert hash */

	/*
	 * Fill token header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_OUTBOUND | data_len);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_encauth_ctr_rfc);

/*
 * eip_tk_authdec_ctr_rfc()
 *	Fill tokens for AEAD inbound traffic.
 */
uint8_t eip_tk_authdec_ctr_rfc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t auth_len = req->assoclen;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_HMAC_DEC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here from cached nonce during setkey.
	 * Byte[0]: nonce from key.
	 * Byte[1]: IV[0] from request.
	 * Byte[2]: IV[1] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = tr->nonce;
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill instructions.
	 */
	*tk_word++ = EIP_TK_INST_HMAC | auth_len;					/* Pure hash */
	*tk_word++ = EIP_TK_INST_HMAC_DEC | (data_len - auth_len - digest_len);		/* Encryption + Hash */
	*tk_word++ = EIP_TK_INST_HMAC_GET | digest_len;					/* Fetch hash/pad */
	*tk_word++ = EIP_TK_INST_HMAC_CHK | digest_len;					/* Verify hash */

	/*
	 * Fill control header.
	 */
	*tk_hdr |= EIP_HW_TOKEN_HDR_CRYPTO_IV16;
	*tk_hdr |= (EIP_HW_TOKEN_HDR_INBOUND | data_len);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_authdec_ctr_rfc);

/*
 * eip_tk_digest()
 *	Fill instruction for Digest calculation.
 */
uint8_t eip_tk_digest(struct eip_tk *tk, struct eip_tr *tr, struct scatterlist *sg, uint32_t *tk_hdr,
		uint8_t ipad_offst, uint8_t pad_words)
{
	uint32_t *tk_word = tk->words;
	uint32_t *tk_ctrl;
	uint8_t opad_offst;

	/*
	 * Initialize the token for ipad & opad generation.
	 */
	tk_ctrl = tk_word;
	tk_word += 2;

	tk_ctrl[0] = EIP_HW_CTRL_LEN(EIP_HW_MAX_CTRL);
	tk_ctrl[0] |= EIP_HW_CTRL_OPTION_UNFINISH_HASH_TO_CTX;
	tk_ctrl[0] |= EIP_HW_CTRL_TOP_HMAC_ADD;
	tk_ctrl[0] |= EIP_HW_CTRL_DIGEST_TYPE;

	/*
	 * Hash algo number is filled in cached TR control word.
	 */
	tk_ctrl[0] |= (tr->ctrl_words[0] & EIP_HW_CTRL_HASH_OP_MASK);
	tk_ctrl[1] = 0x0;

	/*
	 * Fill instructiion.
	 * We first update inner digest and then outer digest. Both of having same size.
	 */
	opad_offst = ipad_offst + pad_words;

	*tk_word++ = EIP_TK_INST_DIGEST | sg->length;
	*tk_word++ = EIP_TK_INST_IPAD_GEN;
	*tk_word++ = EIP_TK_INST_NOP;
	*tk_word++ = EIP_TK_INST_OPAD_GEN;
	*tk_word++ = EIP_TK_INST_IPAD_ADD | EIP_TK_INST_CONTEXT_ACCESS_LEN(pad_words) | ipad_offst;
	*tk_word++ = EIP_TK_INST_OPAD_ADD | EIP_TK_INST_CONTEXT_ACCESS_LEN(pad_words) | opad_offst;

	/*
	 * Fill command token header.
	 */
	*tk_hdr = EIP_HW_TOKEN_HDR_DIGEST | sg->length;

	pr_debug("%px: Digest token filled for digest size(%u) pad words(%u) data len(%u)\n", tk,
			tr->digest_len, pad_words, sg->length);
	return (tk_word - tk->words);
}


/*
 * eip_tk_encauth_gcm()
 *	Fill tokens for AEAD outbound traffic.
 */
uint8_t eip_tk_encauth_gcm(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t auth_len = req->assoclen;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC_HMAC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here. In case of GCM linux only give 12 bytes of IV.
	 * We add additional 4 bytes of counter to make it 16 bytes as this is
	 * expected from hardware.
	 * Byte[0..2]: IV[0..2] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = iv_word[2];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill instructions and token header.
	 * For non RFC case IV is included for authentication hence skip length is 0.
	 */
	tk_word += eip_tk_encauth_gcm_cmn(tk_word, auth_len, 0, data_len, digest_len, tk_hdr);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_encauth_gcm);

/*
 * eip_tk_authdec_gcm()
 *	Fill tokens for AEAD inbound traffic.
 */
uint8_t eip_tk_authdec_gcm(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t auth_len = req->assoclen;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_HMAC_DEC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here. In case of GCM linux only give 12 bytes of IV.
	 * We add additional 4 bytes of counter to make it 16 bytes as this is
	 * expected from hardware.
	 * Byte[0..2]: IV[0..2] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = iv_word[2];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill token instructions and token header
	 * For non RFC case IV is included for authentication hence skip length is 0.
	 */
	tk_word += eip_tk_authdec_gcm_cmn(tk_word, auth_len, 0, data_len, digest_len, tk_hdr);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_authdec_gcm);

/*
 * eip_tk_encauth_gcm_rfc()
 *	Fill encryption tokens followed by gmac tokens.
 */
uint8_t eip_tk_encauth_gcm_rfc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t iv_len = crypto_aead_ivsize(tfm);
	uint16_t auth_len = req->assoclen - iv_len;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_ENC_HMAC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here from cached nonce during tr alloc.
	 * Byte[0]: nonce from key.
	 * Byte[1]: IV[0] from request.
	 * Byte[2]: IV[1] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = tr->nonce;
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill token instructions and token header
	 * For RFC case IV is not included for authentication.
	 */
	tk_word += eip_tk_encauth_gcm_cmn(tk_word, auth_len, iv_len, data_len, digest_len, tk_hdr);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_encauth_gcm_rfc);

/*
 * eip_tk_authdec_gcm_rfc()
 *	Fill gmac tokens followed by decryption tokens.
 */
uint8_t eip_tk_authdec_gcm_rfc(struct eip_tk *tk, struct eip_tr *tr, eip_req_t eip_req, uint32_t *tk_hdr)
{
	struct aead_request *req = eip_req2aead_request(eip_req);
	struct crypto_aead *tfm = crypto_aead_reqtfm(req);
	uint16_t data_len = req->cryptlen + req->assoclen;
	uint16_t digest_len = crypto_aead_authsize(tfm);
	uint32_t *iv_word = (uint32_t *)req->iv;
	uint16_t iv_len = crypto_aead_ivsize(tfm);
	uint16_t auth_len = req->assoclen - iv_len;
	uint32_t *tk_word = tk->words;

	/*
	 * Fill token control info.
	 */
	*tk_word++ = tr->ctrl_words[0] | EIP_TK_CTRL_OP_HMAC_DEC;
	*tk_word++ = tr->ctrl_words[1];

	/*
	 * We construct IV here from cached nonce during setkey.
	 * Byte[0]: nonce from key.
	 * Byte[1]: IV[0] from request.
	 * Byte[2]: IV[1] from request.
	 * Byte[3]: Counter set to 1.
	 */
	*tk_word++ = tr->nonce;
	*tk_word++ = iv_word[0];
	*tk_word++ = iv_word[1];
	*tk_word++ = ntohl(0x1);

	/*
	 * Fill token instructions and token header
	 * For RFC case IV is not included for authentication
	 */
	tk_word += eip_tk_authdec_gcm_cmn(tk_word, auth_len, iv_len, data_len, digest_len, tk_hdr);

	/*
	 * Total token words.
	 */
	return (tk_word - tk->words);
}
EXPORT_SYMBOL(eip_tk_authdec_gcm_rfc);
