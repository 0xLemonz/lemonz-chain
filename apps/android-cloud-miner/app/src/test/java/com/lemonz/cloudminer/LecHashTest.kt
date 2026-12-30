package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.Blake3
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.LecHash
import com.lemonz.cloudminer.core.field
import com.lemonz.cloudminer.core.long
import com.lemonz.cloudminer.core.str
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

/** Cross-language digest vectors shared with the Rust `lec-pool` server. */
class LecHashTest {
    private val requestDigestStatus = "9082e4bf1e62ad83db6297043cf0973ccd1c7911b0d7de274e88c9d81080366b"
    private val registrationDigestSample = "8d56ce99233cef230d67697d19dd4df8401011098ccc75d1ed22b91d53e17874"
    private val deviceIdP256Sample = "c7f55d581081e05a63f46c00d50eb397"
    private val deviceIdEdSample = "fc19afab58afe20cec72b473ecde63f7"
    private val sha256OfRequestDigest = "0e22f5132adb2a3f14081bcb54c36b79be070ec7c82cc50e264b21d06c9fd3d9"
    private val leaseRequestDigestSample = "f81f1d10ab5dc6197890632b2fc5575933ae9e5160d169c5e46042b8d6e877d8"
    private val sampleDeviceName = "android-pixel-9"
    private val samplePubkey65Hex = "0404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404040404"
    private val sampleNetworkId = 68
    private val sampleZuDevnet = "zud1q9zqz2cqexwc764ky7p0pds4e2vgw40ux4tcmxr2vzrnqkqfq8829vt80ekugcynprg3twzrlegegqjzqep6x9a6ahdyj5ff2ehy2xesg99h3a7k9ta38p7kdhwaucxcvqhzputsatmgpgc2wycz7hj966ny2zkng2rn3x2snj98glynnw4r4p5puvluuv8f45sy83xsm83dv28cedpqvktue3a37xyjpmmcuuddtq98d3stka7vhucua8y58uadh5nhfxu395we8cqs4xz5qsx6wfkdnyu5ymhjd48lkaza0vuc406xtdxs567s5xlr0j8gvcnsa7utwdkwj75mh8dzlv5r7q9g77wap3lfhec094wuu2t2rll4wwztq5829l3gv0hq905g5vd9rr8eymaheuj6xl8eg3ye5yhm4xzvpmz9cnpquwxtlzcktj3fmhsg5dhcxq7wwwjhcl3k3dxhv9c3826nl8rfeuj9r6ns94u905mkxqhp62zpl8p4thqf4jdrkku7j9djwnmdl0cxd0clshwe68na70ghlzpfug6sy650c4xfalw2wxjh4rtjr393qmxzkw94syk54zej0yuuslcvcuh5htlzctynhdagmyf3tkp8wxt0r7qk0kt0zeyp6rct20962mh9r03n2vyep93rne0mxkdqjwydh4v82j4s5v0yy02kuvkd0ex4a6rajwwtl203tm8jjc66tt87maputtxhwp40787mk5gs8wudgwgrmdpnph7x6sssqkmy0q93hpvpudjttgs654s2qhq0q0h0jzjwtjgcwj8z5zz34qs89jz5c30vd5gge8fkzjyk6g396t7wkdac8y4v3d8ztr93earpz02jsdvaggaz40y0nsac8pzrlr8ahwxlvqhaq5ntuyc446r0zx6qsd0kfnhdrm6rsg3yt6eey34rpzmd54hkpn3az48sykvccgked9rw4yqhp7fea3wwwk6ug29hstvvvv6tfjysgyc6zln8y3mzl0yt37h2ww90harfnp49y7fmkzse58hhm4ey7wdhjx0sheee5tyrznkpe2t87azfj4xncm006jy7mwdruaxeaawg34h05m6zsfmxg6n0fmgt3f5k0zkh4d95xns3jwagy27k3fyjdy9qvtft6pjhjngs34ytuzne55nchy7dxzuf94p3" +
            "d0jkmuv9lm2ly9e9r80vxl5myys4s23y34jgwnu4a5cr0ynef8q5mrn4n8d4sj02pjlksatdelxfwzpcqk6aqgfxdlr5lsha894jcqg7m9pwx6a5lvhksa7f6uk3u3clegqql42yadtldwg9d8cgejmnz4w7y43untqy848wlsprq6rgqmd3p8xts0hufklunj3jqs7j8l8hj08dqjpvpgmfrmd7yynzk6406swrcuvzx3zcgxm2chrqwyw50tjamv4kxa3n0lv79qy6wny8vqyxzdplj7rgsend2gr39ta9t5ef30r7f6wm99ds57txpjclp80pf3fcr946qmcjm7wtdnjay59kjhl3a94hcgk9c3tsc6pkw9xdw3nsgfyfa4zcs7vztd46d57ds5e67ypuz3cum37h8llf8j540l5dy7yzzcl35325vlwdkvws6e94dl0djnug07j0asg8gk4wep5dag2dgcf6uec7tu2fj89e237m9vjhcxug66um02pv2ft5s0r5p8cj4cz5dx289xwp7wcm59lfh3q9pv4j7tw50eaxgevtkf3vgkclw8y569wkpv0rpmx2rewalgrwnnu249p85cdvpq220z8qt2r9pzzcqtr4zkzh5v5cy8a4edudzqgthskfrs2xdly4r2wy8rzf25mvv79l9uwsxqdp8ptsdcfweg9s9qpmrsyy5xpa7lha6qydd5jerw2pf9nmpuclswgfccacn8fut8ld0ac3r6a33qu4699gx22h4dfh3r2try08t2v2vpxyeuwyegk274l2suswwvl7vw2n0fttr8wqr6vhm8tymcv7a8nk96fsu3x4jj8uftssm3qmk9vtyrj72mv4rknwhvesuy7j82vfy9ry0encsu6yuht6qr9wvn08wa9h24sj83w0psg85uvcdqcvkdyc89dkhcj26a2rm4n02eheuy6gjtj0y5unpq39l69duf6wq3mt4wsntcmwlcqj96sg397prck0n2wckqmkahjsauhwr7yfkqc4hzg3e9k6mgv2qmvdudtjxp3zkltavepwypdapmxx83xeqgmgqgfm8mfc8jyvxy45ky8l037vc0v024zj3kavzcmrk4afluvl5dc3k3nrvegng3p5pchcndfvhdca5a9wcpcp825c7np85eqp00vyldz0dpdsh3lp6fxd" +
            "0nxex3x8uvgplg5g65prxxecaq4n7k5n69m8fcd5dc3ze7ukg76maa2csdkahu96qjqn3jta4znczwv46zkfsg77ne4zscpvvwsm4ptvjqy44nq0rvjhv0s9v7848zwe0tc4hxg8esl7zsawfyxhrdu564ljdm36t589ehjhlmxwcnw6ql44zxq2a4hleqvc86ncrsckj0qx2y53k5psea69q9szf7ue8dezawn5alnctz5h574a2yqsqqeqqp3vwp2shc90muav3g85dxnvssrjt7pq3d43cs62e4hfm6x05trt6tzs439"
    private val canonicalPayloadSample = """{"ack_pool_fee_bps":200,"duration_epochs":2,"op":"request","payout_address":"zud1q9zqz2cqexwc764ky7p0pds4e2vgw40ux4tcmxr2vzrnqkqfq8829vt80ekugcynprg3twzrlegegqjzqep6x9a6ahdyj5ff2ehy2xesg99h3a7k9ta38p7kdhwaucxcvqhzputsatmgpgc2wycz7hj966ny2zkng2rn3x2snj98glynnw4r4p5puvluuv8f45sy83xsm83dv28cedpqvktue3a37xyjpmmcuuddtq98d3stka7vhucua8y58uadh5nhfxu395we8cqs4xz5qsx6wfkdnyu5ymhjd48lkaza0vuc406xtdxs567s5xlr0j8gvcnsa7utwdkwj75mh8dzlv5r7q9g77wap3lfhec094wuu2t2rll4wwztq5829l3gv0hq905g5vd9rr8eymaheuj6xl8eg3ye5yhm4xzvpmz9cnpquwxtlzcktj3fmhsg5dhcxq7wwwjhcl3k3dxhv9c3826nl8rfeuj9r6ns94u905mkxqhp62zpl8p4thqf4jdrkku7j9djwnmdl0cxd0clshwe68na70ghlzpfug6sy650c4xfalw2wxjh4rtjr393qmxzkw94syk54zej0yuuslcvcuh5htlzctynhdagmyf3tkp8wxt0r7qk0kt0zeyp6rct20962mh9r03n2vyep93rne0mxkdqjwydh4v82j4s5v0yy02kuvkd0ex4a6rajwwtl203tm8jjc66tt87maputtxhwp40787mk5gs8wudgwgrmdpnph7x6sssqkmy0q93hpvpudjttgs654s2qhq0q0h0jzjwtjgcwj8z5zz34qs89jz5c30vd5gge8fkzjyk6g396t7wkdac8y4v3d8ztr93earpz02jsdvaggaz40y0nsac8pzrlr8ahwxlvqhaq5ntuyc446r0zx6qsd0kfnhdrm6rsg3yt6eey34rpzmd54hkpn3az48sykvccgked9rw4yqhp7fea3wwwk6ug29hstvvvv6tfjysgyc6zln8y3mzl0yt37h2ww90harfnp49y7fmkzse58hhm4ey7wdhjx0sheee5tyrznkpe2t87azfj4xncm006jy7mwdruaxeaawg34h05m6zsfmxg6n0fmgt3f5k0zkh4d95xns3jwagy27k3fyjdy9qvtft6pjhjngs34ytuzne55nchy7dxzuf94p3d0jkmuv9lm2ly9e9r80vxl5myys4s23y34jgwnu4a5cr0ynef8q5mrn4n8d4sj02pjlksatdelxfwzpcqk6aqgfxdlr5lsha894jcqg7m9pwx6a5lvhksa7f6uk3u3clegqql42yadtldwg9d8cgejmnz4w7y43untqy848wlsprq6rgqmd3p8xts0hufklunj3jqs7j8l8hj08dqjpvpgmfrmd7yynzk6406swrcuvzx3zcgxm2chrqwyw50tjamv4kxa3n0lv79qy6wny8vqyxzdplj7rgsend2gr39ta9t5ef30r7f6wm99ds57txpjclp80pf3fcr946qmcjm7wtdnjay59kjhl3a94hcgk9c3tsc6pkw9xdw3nsgfyfa4zcs7vztd46d57ds5e67ypuz3cum37h8llf8j540l5dy7yzzcl35325vlwdkvws6e94dl0djnug07j0asg8gk4wep5dag2dgcf6uec7tu2fj89e237m9vjhcxug66um02pv2ft5s0r5p8cj4cz5dx289xwp7wcm59lfh3q9pv4j7tw50eaxgevtkf3vgkclw8y569wkpv0rpmx2rewalgrwnnu249p85cdvpq220z8qt2r9pzzcqtr4zkzh5v5cy8a4edudzqgthskfrs2xdly4r2wy8rzf25mvv79l9uwsxqdp8ptsdcfweg9s9qpmrsyy5xpa7lha6qydd5jerw2pf9nmpuclswgfccacn8fut8ld0ac3r6a33qu4699gx22h4dfh3r2try08t2v2vpxyeuwyegk274l2suswwvl7vw2n0fttr8wqr6vhm8tymcv7a8nk96fsu3x4jj8uftssm3qmk9vtyrj72mv4rknwhvesuy7j82vfy9ry0encsu6yuht6qr9wvn08wa9h24sj83w0psg85uvcdqcvkdyc89dkhcj26a2rm4n02eheuy6gjtj0y5unpq39l69duf6wq3mt4wsntcmwlcqj96sg397prck0n2wckqmkahjsauhwr7yfkqc4hzg3e9k6mgv2qmvdudtjxp3zkltavepwypdapmxx83xeqgmgqgfm8mfc8jyvxy45ky8l037vc0v024zj3kavzcmrk4afluvl5dc3k3nrvegng3p5pchcndfvhdca5a9wcpcp825c7np85eqp00vyldz0dpdsh3lp6fxd0nxex3x8uvgplg5g65prxxecaq4n7k5n69m8fcd5dc3ze7ukg76maa2csdkahu96qjqn3jta4znczwv46zkfsg77ne4zscpvvwsm4ptvjqy44nq0rvjhv0s9v7848zwe0tc4hxg8esl7zsawfyxhrdu564ljdm36t589ehjhlmxwcnw6ql44zxq2a4hleqvc86ncrsckj0qx2y53k5psea69q9szf7ue8dezawn5alnctz5h574a2yqsqqeqqp3vwp2shc90muav3g85dxnvssrjt7pq3d43cs62e4hfm6x05trt6tzs439","requested_hps":100000000000,"worker_pool_id":"pool-eu-1"}"""

    @Test
    fun requestDigestMatchesRust() {
        val d = LecHash.requestDigest("POST", "/v1/pool/status", "{}".toByteArray(Charsets.UTF_8), 7L, 1_800_000_000L)
        assertEquals(requestDigestStatus, Blake3.hex(d))
    }

    @Test
    fun registrationDigestMatchesRust() {
        val pk = Hex.decode(samplePubkey65Hex)
        val d = LecHash.registrationDigest(
            networkId = sampleNetworkId,
            schemeByte = LecHash.SCHEME_ECDSA_P256,
            publicKey = pk,
            payoutAddress = sampleZuDevnet,
            deviceName = sampleDeviceName,
            nonce = 1L,
            timestamp = 1_800_000_000L,
        )
        assertEquals(registrationDigestSample, Blake3.hex(d))
    }

    @Test
    fun deviceIdsMatchRust() {
        assertEquals(deviceIdP256Sample, LecHash.deriveDeviceId(LecHash.SCHEME_ECDSA_P256, Hex.decode(samplePubkey65Hex)))
        assertEquals(deviceIdEdSample, LecHash.deriveDeviceId(LecHash.SCHEME_ED25519, ByteArray(32) { 7 }))
    }

    @Test
    fun canonicalPayloadMatchesLecJsonSortedOutput() {
        val payload = JsonVal.obj(
            "op" to JsonVal.str("request"),
            "worker_pool_id" to JsonVal.str("pool-eu-1"),
            "requested_hps" to JsonVal.num(100_000_000_000L),
            "duration_epochs" to JsonVal.num(2L),
            "payout_address" to JsonVal.str(sampleZuDevnet),
            "ack_pool_fee_bps" to JsonVal.num(200L),
        )
        val canonical = String(LecHash.canonicalPayload(payload), Charsets.UTF_8)
        assertEquals(canonicalPayloadSample, canonical)
        val d = LecHash.requestDigest("POST", "/v1/pool/lease", canonical.toByteArray(Charsets.UTF_8), 2L, 1_800_000_000L)
        assertEquals(leaseRequestDigestSample, Blake3.hex(d))
        // Re-parsing the canonical form and re-encoding is stable.
        assertEquals(canonical, JsonVal.parse(canonical).encode())
    }

    @Test
    fun envelopeCarriesAuthAndPayload() {
        val env = LecHash.envelope("abc", 5L, 1_800_000_000L, "00ff", JsonVal.obj("op" to JsonVal.str("flush")))
        val parsed = JsonVal.parse(env)
        val auth = parsed.field("auth")
        assertEquals("abc", auth.str("device_id"))
        assertEquals(5L, auth.long("nonce"))
        assertEquals("flush", parsed.field("payload").str("op"))
        assertTrue(env.contains("\"signature\":\"00ff\""))
    }

    @Test
    fun sha256HelperMatchesServerEcdsaDigestStep() {
        // The server computes z = SHA-256(request_digest); expose the same step for tests.
        val d = Hex.decode(requestDigestStatus)
        val md = java.security.MessageDigest.getInstance("SHA-256").digest(d)
        assertEquals(sha256OfRequestDigest, Hex.encode(md))
    }
}
