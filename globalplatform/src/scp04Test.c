/*
 *  Copyright (c) 2005-2026, Karsten Ohme
 *  This file is part of GlobalPlatform.
 *
 *  GlobalPlatform is free software: you can redistribute it and/or modify
 *  it under the terms of the GNU Lesser General Public License as published by
 *  the Free Software Foundation, either version 3 of the License, or
 *  (at your option) any later version.
 *
 *  GlobalPlatform is distributed in the hope that it will be useful,
 *  but WITHOUT ANY WARRANTY; without even the implied warranty of
 *  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *  GNU Lesser General Public License for more details.
 *
 *  You should have received a copy of the GNU Lesser General Public License
 *  along with GlobalPlatform.  If not, see <https://www.gnu.org/licenses/>.
 *
 * In addition, as a special exception, the copyright holders give
 * permission to link the code of portions of this program with the
 * OpenSSL library under certain conditions as described in each
 * individual source file, and distribute linked combinations
 * including the two.
 * You must obey the GNU Lesser General Public License in all respects
 * for all of the code used other than OpenSSL.  If you modify
 * file(s) with this exception, you may extend this exception to your
 * version of the file(s), but you are not obligated to do so.  If you
 * do not wish to do so, delete this exception statement from your
 * version.
 */
#include <stdarg.h>
#include <stddef.h>
#include <setjmp.h>
#include <string.h>
#include <cmocka.h>
#include "testUtil.h"
#include "crypto.h"

/* Known answers generated independently with Python cryptography: SP800-108
 * counter-mode CMAC, CBC with ISO 7816 padding, and GCM with a 16-byte IV.
 * Inputs are consecutive bytes starting at 00 (host), 20/50/80 (ENC/MAC/DEK).
 * List 8102 || ID includes an unknown multibyte identifier in the transcript. */
struct vector {
    BYTE config, length, options, level;
    const char *initResponse, *external, *senc, *smac, *responseKey;
    const char *command1, *response1, *command2, *response2;
};
static const struct vector vectors[] = {
    { 1, 16, 0x60, 0x33,
      "a0309104040160018b10101112131415161718191a1b1c1d1e1f8c100622421a49f6826c4026fe8a7e7773a29f71038102019000",
      "84823300228d104d6629b7a1fcd068fab43396dbdbe1f6c5e2e7ef1a2afb0f096b5e5088a4fbb4",
      "2d8e0d6255fb719bc1ca8cf7c14ca442",
      "20f369792e9a3e4b074b70e1ab3a4c3a",
      "50e84f28d1cf31222555ff3034471a35",
      "84da000120bcd8fa3d4641a6f593f1f429e91f1153260e6a778bc53152983551b932a8de31",
      "02793d2e79369aee724f8cda369f7f6bd488901e34d52164dbe1fceb40e465e56200",
      "84da000120bfc078e0f4878c29cb6fcea607a5794c33eca34e77c67f84f5050d9a73f33e02",
      "cd472f8f8ca97a79a507faf8c793ea6c545029d69acd062fbfbcc4fa8fae46e59000" },
    { 1, 24, 0x70, 0x11,
      "a03591040401700192030000018b1074be953a6ccea3654e343d6dd371a0a18c10e05a163618804bdb3dd8c7f24b2d83af9f71038102019000",
      "84821100228d10facc3aa6f40bd4f4a4a64cd37fc503754f1f4d28709bb1744cabccc2787cf74f",
      "651da4d3fd8d0b56221888ca83371dd22a66b7016fecfacd",
      "43833be186c7d5fbd24b30ab1309277fa6c2a83c76a0fe59",
      "33e296749e6a2142a95bfb7438e8282b0f6c89e9ab0f7fb8",
      "84da00011308090a40f49b5f5eea086321cf4eabcd8edc0f",
      "1122295e1a6d2d2d7fe7a385893291c725fe6200",
      "84da00011308090a9d7ad497c18725abe59fba85bee44497",
      "11221b862e686f9f42851421d8c55d0aac559000" },
    { 1, 32, 0x60, 0x03,
      "a0309104040160018b10101112131415161718191a1b1c1d1e1f8c103e83622f0cf79af7b1c7a04f70eef22f9f71038102019000",
      "84820300228d10f4b7ae54ad6b53181e567b2af131a3564d0fb398972f36bf5f3142e96fa31487",
      "fd25d5bde559f30b138653ef09587575ebe721b04014127e4125b26a86aaca9d",
      "4748b598c809e6f1e73fc51ef69d2c10105674d20eabf26371ff9b2e5ae2ab33",
      "8445f22a95e0a79143377d5770b19f43f058028801f358cdae3d12480588e554",
      "84da0001206d36c7f03cf9013d70977331e401a7cd4b3d953e8e654828ec6f256c44096d27",
      "11226200",
      "84da000120ed3ad789fe812ec65ffcf022e4e9e719cb01e47c537c47589ba7cf042bb655e4",
      "11229000" },
    { 2, 16, 0x70, 0x33,
      "a03591040402700192030000018b108cdf4b20246a7efc0080e94e4a33e9df8c10d1462547a0b4e8c3c8d66f1834b9bd229f71038102029000",
      "84823300228d10e2807508f6df4480c7442c3d84277694a06944e05991f419d511b5625b825a42",
      "d93053b0d36be2b60ee18fd7456df6f7",
      "e2122c68c325caac84106ae8bc374cb6",
      "421a09ec672e8036e47f2bbd4e578293",
      "84da000120bb34f68a654ab1ca707927cd943f32a9aad864a8095485452e40ee75f9c5bc75",
      "93c82cc64868877690cefce52ff97292564b10facf59a1fd907f0900acd9899f6200",
      "84da000120bfdd94b844a0fad32cd40af12a3d2460df2338e38795e2e15774b8c4ffd6b32b",
      "9cf1206c52f99ea81ede1f595851ccc7cc0e9c23b13a0a82592c01a352a46a739000" },
    { 2, 16, 0x60, 0x01,
      "a0309104040260018b10101112131415161718191a1b1c1d1e1f8c10f698eb88827f15709ed3636d800a7aa09f71038102029000",
      "84820100228d1038943e23fdf91197c78dd2eb75605b5501c1e32f5e25a16efb98e42a4e849977",
      "d4ce3b7b96d593d8b3191a54c2892deb",
      "b2919821a87dfed88e0e69ff579e9d71",
      "3faab635ce7bbc987e38e32aca0b42a6",
      "84da00011308090afe3bf79337143ba1dfc4f79fe360b6e1",
      "11226200",
      "84da00011308090ad921b9925bd94a3a93e3572e08e1acba",
      "11229000" },
    { 3, 16, 0x70, 0x33,
      "a03591040403700192030000018b1086603eb40e4f93b65b6ca076cf89d5288c100457f5bc96c0657212aaf5ba2a28d3629f71038102039000",
      "84823300228d10af7ca05685b17628b15a5ea46feb6aa36f744a7fd2b8522df208066c8111a861",
      "84c099824add226ba2e7f2165140e265",
      "fc37ea212b2ee6408d6c7a4d66b7b274",
      "2e3e77f3cc849df3a0bf55dea63ce0de",
      "84da00011383e3144934b64e5e44b1299791430132c04647",
      "83f6c1a6ea49b29e791b744b4f4ca1c5a5536200",
      "84da00011358cda7463c4b1e41a8a2f8297678e1742975c7",
      "be0100dcaa9e05b0cc3e58c830b87774dc8a9000" },
    { 3, 24, 0x60, 0x11,
      "a0309104040360018b10101112131415161718191a1b1c1d1e1f8c10e508754592d9072f0d8e112fa7b24c089f71038102039000",
      "84821100228d10808b9836a0a4bd939b64afe338881d2dcf180936ff43a758a7f4a4bdc128c1c5",
      "9882d463c9fcb4860339e029222a0656ca72362254e6226a",
      "9a834a9eaf75a56e667db7c8899382f9412d454a0e3a68f1",
      "432925193e220f6633e28593d52827b4bd7803935a02b859",
      "84da00011308090a1d5b0c1c0d2f725e5799c9d9fa2413e8",
      "112234b962b7c438a9806ce560698687235c6200",
      "84da00011308090a52bcbdbdc7f05399de92e871c8886684",
      "112220ed565e9734ae3521fdc107393481309000" },
    { 3, 32, 0x60, 0x13,
      "a0309104040360018b10101112131415161718191a1b1c1d1e1f8c10d7cfc5fb5c0ebf5dd83f337791c96cb39f71038102039000",
      "84821300228d10772ae22c6fe31a7af3258fd525f4ebf277e648bf7e6fed46d56541123f91f003",
      "d2d9128c26fad75924e4a641525ae6a8b81642599c4fc7a6ded49133215498d9",
      "f690bff03842fee3e6d0fffeb9111210efe86a85b84050353d130a280e7ee87a",
      "3f204118bf72b8213ac707bddc739243612a8ce229415234470e28d05dcd8511",
      "84da0001134ecb28cad208a4a4f9b25fcd5f76e4cef31b80",
      "1122640418b83ece565359ea01131d3114e96200",
      "84da0001136043df17fb10270c6d0b86820bb65ea6458a73",
      "112280b88125b63e566fd1b8a1a02836dfed9000" },
    { 1, 16, 0x60, 0x00,
      "a0309104040160018b10101112131415161718191a1b1c1d1e1f8c100622421a49f6826c4026fe8a7e7773a29f71038102019000",
      "84820000228d104d6629b7a1fcd068fab43396dbdbe1f6f228a4030a48fe1a6558e42c38b7acf5",
      "2d8e0d6255fb719bc1ca8cf7c14ca442",
      "20f369792e9a3e4b074b70e1ab3a4c3a",
      "50e84f28d1cf31222555ff3034471a35",
      "80da00010308090a",
      "11226200",
      "80da00010308090a",
      "11229000" },
};

static OPGP_CARD_CONTEXT ctx;
static OPGP_CARD_INFO card;
static BYTE host[16], enc[32], mac[32], dek[32];
static BYTE aid[] = {0xa0,0,0,1,0x51,0,0,0};

struct exchange {
    BYTE cmd[512], response[512];
    DWORD cmdLen, responseLen;
};
static struct exchange script[16];
static unsigned queued, consumed;

static DWORD decode(const char *hex, BYTE *out) {
    DWORD len = strlen(hex) / 2;
    hex_to_byte_array(hex, out, &len);
    return len;
}

static struct exchange *queue(const char *cmd, const char *response) {
    assert_true(queued < sizeof(script)/sizeof(script[0]));
    struct exchange *step = &script[queued++];
    assert_true(strlen(cmd)/2 <= sizeof(step->cmd));
    assert_true(strlen(response)/2 <= sizeof(step->response));
    step->cmdLen = decode(cmd, step->cmd);
    step->responseLen = decode(response, step->response);
    return step;
}

static OPGP_ERROR_STATUS transmit(OPGP_CARD_CONTEXT unused, OPGP_CARD_INFO unusedInfo,
        PBYTE cmd, DWORD length, PBYTE reply, PDWORD replyLen) {
    (void)unused; (void)unusedInfo;
    assert_true(consumed < queued);
    struct exchange *step = &script[consumed++];
    assert_int_equal(length, step->cmdLen);
    assert_memory_equal(cmd, step->cmd, length);
    assert_true(*replyLen >= step->responseLen);
    *replyLen = step->responseLen;
    memcpy(reply, step->response, *replyLen);
    OPGP_ERROR_STATUS status;
    OPGP_ERROR_CREATE_NO_ERROR_WITH_CODE(status, OPGP_ISO7816_ERROR_PREFIX |
            (reply[*replyLen-2] << 8) | reply[*replyLen-1], "test card");
    return status;
}

static void reset(void) {
    assert_int_equal(queued, consumed);
    queued = consumed = 0;
    ctx.connectionFunctions.sendAPDU = transmit;
    card.specVersion = GP_211;
    for (unsigned i = 0; i < sizeof(enc); ++i) {
        enc[i] = 0x20 + i;
        mac[i] = 0x50 + i;
        dek[i] = 0x80 + i;
        if (i < sizeof(host)) host[i] = i;
    }
}

static struct exchange *init_update(const struct vector *v) {
    struct exchange *step = queue("805001ff158001018a10000102030405060708090a0b0c0d0e0f00", v->initResponse);
    step->cmd[7] = v->config;
    expect_value(__wrap_RAND_bytes, num, 16);
    will_return(__wrap_RAND_bytes, host);
    return step;
}

static OPGP_ERROR_STATUS open_channel(const struct vector *v, BYTE config, GP211_SECURITY_INFO *sec) {
    memcpy(sec->invokingAid, aid, sizeof(aid));
    sec->invokingAidLength = sizeof(aid);
    return GP211_scp04_authenticate(ctx, card, enc, mac, dek, v->length, 1,
            config, GP211_SCP04_AUTO, v->level, sec);
}

static void expect_key(const char *hex, const BYTE *value, DWORD length) {
    BYTE expected[32];
    assert_int_equal(decode(hex, expected), length);
    assert_memory_equal(expected, value, length);
}

static void known_answers(void **state) {
    (void)state;
    for (size_t i = 0; i < sizeof(vectors)/sizeof(vectors[0]); i++) {
        const struct vector *v = &vectors[i];
        GP211_SECURITY_INFO sec = {0};
        reset();
        if (i == 0) queue("80ca9f7100", "9f71038102019000");
        init_update(v);
        queue(v->external, "9000");
        OPGP_ERROR_STATUS status;
        if (i == 0) {
            status = GP211_mutual_authentication(ctx, card, NULL, enc, mac, dek, v->length,
                    1, 0, GP211_SCP04, v->options, v->level, OPGP_DERIVATION_METHOD_NONE,
                    NULL, 0, NULL, 0, NULL, &sec);
        } else {
            status = open_channel(v, v->config, &sec);
        }
        assert_false(OPGP_ERROR_CHECK(status));
        expect_key(v->senc, sec.encryptionSessionKey, v->length);
        expect_key(v->smac, sec.C_MACSessionKey, v->length);
        expect_key(v->responseKey, sec.R_MACSessionKey, v->length);
        assert_int_equal(sec.secureChannelProtocolImpl, v->options);
        assert_int_equal(sec.scp04Config, v->config);
        queue(v->command1, v->response1);
        queue(v->command2, v->response2);
        for (int j = 0; j < 2; j++) {
            BYTE cmd[] = {0x80,0xda,0,1,3,8,9,10}, reply[4];
            DWORD replyLen = sizeof(reply);
            assert_false(OPGP_ERROR_CHECK(OPGP_send_APDU(ctx, card, &sec, cmd, sizeof(cmd), reply, &replyLen)));
            assert_int_equal(replyLen, 4);
            BYTE expected[] = {0x11,0x22,j == 0 ? 0x62 : 0x90,0};
            assert_memory_equal(reply, expected, 4);
        }
    }
    reset();
}

static void rejected_authentication(void **state) {
    (void)state;
    const struct vector *v = vectors;
    for (unsigned i = 0; i < 7; ++i) {
        reset();
        GP211_SECURITY_INFO sec = {0};
        sec.secureChannelProtocol = GP211_SCP03;
        struct exchange *step = init_update(v);
        switch (i) {
            case 0: step->response[1] = 0x7f; break; /* truncated outer TLV */
            case 1: step->response[5] = 3; break; /* echoed configuration */
            case 2: step->response[7] = 2; break; /* key version */
            case 3: step->response[29] ^= 1; break; /* card cryptogram */
            case 4: step->response[step->responseLen-4] ^= 1; break; /* bound list */
            case 5: step->response[6] |= 0x10; break; /* missing sequence */
            case 6: queue(v->external, "6300"); break;
        }
        assert_true(OPGP_ERROR_CHECK(open_channel(v, 1, &sec)));
        assert_int_equal(sec.secureChannelProtocol, 0);
        BYTE zero[32] = {0};
        assert_memory_equal(zero, sec.C_MACSessionKey, 32);
    }
    reset();
    GP211_SECURITY_INFO sec = {0};
    queue("80ca9f7100", "9f710201039000");
    assert_int_equal(open_channel(v, 0, &sec).errorCode, GP211_ERROR_SCP04_CONFIG_REQUIRED);
    reset();
}

static void response_integrity(void **state) {
    (void)state;
    for (unsigned i = 0; i < 2; ++i) {
        const struct vector *v = &vectors[i ? 5 : 0];
        reset();
        GP211_SECURITY_INFO sec = {0};
        init_update(v);
        queue(v->external, "9000");
        assert_false(OPGP_ERROR_CHECK(open_channel(v, v->config, &sec)));
        struct exchange *step = queue(v->command1, i ? v->response1 : "6a88");
        if (i) step->response[step->responseLen - 3] ^= 1;
        BYTE cmd[] = {0x80,0xda,0,1,3,8,9,10}, reply[4] = {0};
        DWORD replyLen = sizeof(reply);
        OPGP_ERROR_STATUS status = OPGP_send_APDU(ctx, card, &sec, cmd, sizeof(cmd), reply, &replyLen);
        if (i) {
            assert_int_equal(status.errorCode, GP211_ERROR_VALIDATION_R_MAC);
            assert_int_equal(replyLen, 0);
            assert_true(OPGP_ERROR_CHECK(OPGP_send_APDU(ctx, card, &sec, cmd, sizeof(cmd), reply, &replyLen)));
        } else {
            assert_false(OPGP_ERROR_CHECK(status));
            assert_int_equal(replyLen, 2);
            assert_int_equal(reply[0], 0x6a);
        }
    }
    reset();
}

/* Independent reference transcript, starting with the existing SCP03 AES keys.
 * Both the key CRTs and the encrypted keys are checked on the wire. */
static void personalization_workflow(void **state) {
    (void)state;
    BYTE oldKey[16], configList[] = {1,2,3}, gcmConfig = 3, sm4Config = 2, completed;
    BYTE data[256];
    for (size_t i = 0; i < sizeof(oldKey); i++) oldKey[i] = 0x10 + i;
    for (size_t i = 0; i < sizeof(data); i++) data[i] = (BYTE)i;
    for (int partial = 0; partial <= 1; partial++) {
        GP211_SECURITY_INFO sec = {0};
        reset();
        queue("8050010008000102030405060700",
            "0000000000000000000001032010111213141516173fc01fc4d8ea01219000");
        queue("8482010010afb900ad3a736ed67a273646742f91b0",
            "9000");
        queue("84e6200016000008a00000015100000000000049b40b8e1065394800",
            "9000");
        queue("84e288000e9f71030102035ad61d9e167b0c74",
            "9000");
        queue("84e6200016000008a0000001510000000000000bc8d245a7c4866800", partial ? "6985" : "9000");
        if (!partial) {
            queue("84e2a8008f00b94bb70797020004980103b9149501008001888101108201018301028403840de5b914950100"
            "8001888101108201028301028403f2a8dfb9149501008001888101108201038301028403f28388811310d31d"
            "d57e62812cddabd1ccaa3c47979b811310b2e415d6f91aa972922cbf41c8819d3a811310fda8ac529f20c009"
            "c8120f69db7da047f8dda024eaef5193",
            "9000");
        }

        expect_value(__wrap_RAND_bytes, num, 8);
        will_return(__wrap_RAND_bytes, host);
        assert_false(OPGP_ERROR_CHECK(GP211_mutual_authentication(ctx, card, NULL,
                oldKey, oldKey, oldKey, sizeof(oldKey), 1, 0, GP211_SCP03, 0x20, 1,
                OPGP_DERIVATION_METHOD_NONE, NULL, 0, NULL, 0, NULL, &sec)));
        OPGP_ERROR_STATUS status = GP211_store_scp04_keys(ctx, card, &sec, aid, sizeof(aid),
                2, GP211_KEY_TYPE_AES, GP211_SCP04_DEFAULT_ACCESS, enc, mac, dek, 16,
                configList, sizeof(configList), &gcmConfig, 1, &completed);
        if (partial) {
            assert_true(OPGP_ERROR_CHECK(status));
            assert_int_equal(status.errorCode, OPGP_ISO7816_ERROR_PREFIX | 0x6985);
            assert_int_equal(completed, GP211_SCP04_CONFIG_LIST_STORED);
            continue;
        }
        assert_false(OPGP_ERROR_CHECK(status));
        assert_int_equal(completed, GP211_SCP04_KEYS_STORED);
        queue("805002ff158001038a10000102030405060708090a0b0c0d0e0f00",
            "a0309104040360028b10101112131415161718191a1b1c1d1e1f8c10b79d6e91eefebdba19f22508e9aba522"
            "9f71030102039000");
        queue("84823300228d10b553ae92ce4e6b8435874dc0f655a764324307ba0700e7f7092724deb584d510",
            "9000");
        queue("84e620001e3f0e1421b73c55837069e55b5c93062414dae4f9d851982971f34f5696a100",
            "b333cdbc89f0d845a5b25c783759f12d9000");
        queue("84e20000ff3bf4cbde3b1d1bcd5d73440d8ee6f95492face9a59c7b7f9102d38d5b3ed6d8b61da0996db9bf4"
            "752c001bf564291c2490aac2d4452bb941bb5ac9c652df9349ac7f1fa0fd9c015741b4bc11d64c394cddb0bb"
            "de9dcbda6a2638b259d85535c308dcad63b3a87d41d0fb463e2ec6b4eaa4fe610a8215341d267ab37981a0c2"
            "f99ff7edb14e73f1243c53face3dab083d893a932d2eb6b4b4d26483524a2cef6b6c9f4eb90bb8569865bd42"
            "350537eba4927c8e672954e72278fc051e78805555ff22b180508b7eb6321e09affa57d00abe864b84f1c858"
            "35fdb3c5945aa6bb5be220d3180dcf8a89d0a87fcaa987d851f80de25c228169d0f095e492a18955",
            "841b2feea2ef72352f92e980b1851a9d9000");
        queue("84e280012139dee8126a70c00270251d1c85ada0e6ff3394c031ae94ff58f2e43550cab7ac28",
            "4d540deeb3dc3022fbdf6e52ce732ca99000");
        queue("84e620001eb5dddc86135d25fb3d53784826a380ba425a45e416eda01d8e0c7237307d00",
            "1a69007a07e00137b47ea24d4e8e8a359000");
        queue("84e2a80097ca6b5a57fcd7166f2774aa1cae4f944b40bee5da48a1e841369ff46604bd0ebdb85cd8830a3a6a"
            "3616939f0e0e050102819c517d1da8d66a94e66a4b6c3c3cbe60b1339fdf41ca12f4a3b007e0a078ff7ede53"
            "be8a76a75fdc711ce3bd566c7c9f8f0a6d64ff40071b4b08829d144f9c44f94d5362d7fad048f1666b3c53d1"
            "2e3328c77f40a0c30cbbc2afcf9a9668b0bb6aad274dbf0a",
            "9dc07326d4042913680dcc04e7d426c59000");

        expect_value(__wrap_RAND_bytes, num, 16);
        will_return(__wrap_RAND_bytes, host);
        assert_false(OPGP_ERROR_CHECK(GP211_scp04_authenticate(ctx, card, enc, mac, dek, 16,
                2, gcmConfig, GP211_SCP04_AUTO, GP211_SCP04_AUTO, &sec)));
        assert_false(OPGP_ERROR_CHECK(GP211_install_for_personalization(ctx, card, &sec, aid, sizeof(aid))));
        assert_false(OPGP_ERROR_CHECK(GP211_store_data(ctx, card, &sec, STORE_DATA_ENCRYPTION_NO_INFORMATION,
                STORE_DATA_FORMAT_NO_INFORMATION, 0, data, sizeof(data))));
        assert_false(OPGP_ERROR_CHECK(GP211_store_scp04_keys(ctx, card, &sec, aid, sizeof(aid),
                3, GP211_KEY_TYPE_SM4, GP211_SCP04_DEFAULT_ACCESS, enc, mac, dek, 16,
                NULL, 0, &sm4Config, 1, &completed)));
        assert_int_equal(completed, GP211_SCP04_KEYS_STORED);
    }
    assert_int_equal(consumed, queued);
}

int main(void) {
    const struct CMUnitTest tests[] = {
        cmocka_unit_test(known_answers),
        cmocka_unit_test(rejected_authentication),
        cmocka_unit_test(response_integrity),
        cmocka_unit_test(personalization_workflow)
    };
    return cmocka_run_group_tests(tests, NULL, NULL);
}
