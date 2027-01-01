package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.PayoutAddressRules
import com.lemonz.cloudminer.core.ShieldedAddressValidator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

/** Live wallet v2 payout address rules used by the One-Tap deploy flow (E-0401 fix). */
class PayoutAddressRulesTest {
    private val staticTestnet = "zu21qf2qzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygplyffa6"
    private val oneTimeTestnet = "zuot1qf2qyqgzqvzq2ps8pqys5zezyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zqy0pw93a"
    private val staticMainnet = "zu21qfxqzyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zyg3zygpnevpm4"
    private val legacyDevnet = "zud1q9zqz2cqexwc764ky7p0pds4e2vgw40ux4tcmxr2vzrnqkqfq8829vt80ekugcynprg3twzrlegegqjzqep6x9a6ahdyj5ff2ehy2xesg99h3a7k9ta38p7kdhwaucxcvqhzputsatmgpgc2wycz7hj966ny2zkng2rn3x2snj98glynnw4r4p5puvluuv8f45sy83xsm83dv28cedpqvktue3a37xyjpmmcuuddtq98d3stka7vhucua8y58uadh5nhfxu395we8cqs4xz5qsx6wfkdnyu5ymhjd48lkaza0vuc406xtdxs567s5xlr0j8gvcnsa7utwdkwj75mh8dzlv5r7q9g77wap3lfhec094wuu2t2rll4wwztq5829l3gv0hq905g5vd9rr8eymaheuj6xl8eg3ye5yhm4xzvpmz9cnpquwxtlzcktj3fmhsg5dhcxq7wwwjhcl3k3dxhv9c3826nl8rfeuj9r6ns94u905mkxqhp62zpl8p4thqf4jdrkku7j9djwnmdl0cxd0clshwe68na70ghlzpfug6sy650c4xfalw2wxjh4rtjr393qmxzkw94syk54zej0yuuslcvcuh5htlzctynhdagmyf3tkp8wxt0r7qk0kt0zeyp6rct20962mh9r03n2vyep93rne0mxkdqjwydh4v82j4s5v0yy02kuvkd0ex4a6rajwwtl203tm8jjc66tt87maputtxhwp40787mk5gs8wudgwgrmdpnph7x6sssqkmy0q93hpvpudjttgs654s2qhq0q0h0jzjwtjgcwj8z5zz34qs89jz5c30vd5gge8fkzjyk6g396t7wkdac8y4v3d8ztr93earpz02jsdvaggaz40y0nsac8pzrlr8ahwxlvqhaq5ntuyc446r0zx6qsd0kfnhdrm6rsg3yt6eey34rpzmd54hkpn3az48sykvccgked9rw4yqhp7fea3wwwk6ug29hstvvvv6tfjysgyc6zln8y3mzl0yt37h2ww90harfnp49y7fmkzse58hhm4ey7wdhjx0sheee5tyrznkpe2t87azfj4xncm006jy7mwdruaxeaawg34h05m6zsfmxg6n0fmgt3f5k0zkh4d95xns3jwagy27k3fyjdy9qvtft6pjhjngs34ytuzne55nchy7dxzuf94p3d0jkmuv9lm2ly9e9r80vxl5myys4s23y34jgwnu4a5cr0ynef8q5mrn4n8d4sj02pjlksatdelxfwzpcqk6aqgfxdlr5lsha894jcqg7m9pwx6a5lvhksa7f6uk3u3clegqql42yadtldwg9d8cgejmnz4w7y43untqy848wlsprq6rgqmd3p8xts0hufklunj3jqs7j8l8hj08dqjpvpgmfrmd7yynzk6406swrcuvzx3zcgxm2chrqwyw50tjamv4kxa3n0lv79qy6wny8vqyxzdplj7rgsend2gr39ta9t5ef30r7f6wm99ds57txpjclp80pf3fcr946qmcjm7wtdnjay59kjhl3a94hcgk9c3tsc6pkw9xdw3nsgfyfa4zcs7vztd46d57ds5e67ypuz3cum37h8llf8j540l5dy7yzzcl35325vlwdkvws6e94dl0djnug07j0asg8gk4wep5dag2dgcf6uec7tu2fj89e237m9vjhcxug66um02pv2ft5s0r5p8cj4cz5dx289xwp7wcm59lfh3q9pv4j7tw50eaxgevtkf3vgkclw8y569wkpv0rpmx2rewalgrwnnu249p85cdvpq220z8qt2r9pzzcqtr4zkzh5v5cy8a4edudzqgthskfrs2xdly4r2wy8rzf25mvv79l9uwsxqdp8ptsdcfweg9s9qpmrsyy5xpa7lha6qydd5jerw2pf9nmpuclswgfccacn8fut8ld0ac3r6a33qu4699gx22h4dfh3r2try08t2v2vpxyeuwyegk274l2suswwvl7vw2n0fttr8wqr6vhm8tymcv7a8nk96fsu3x4jj8uftssm3qmk9vtyrj72mv4rknwhvesuy7j82vfy9ry0encsu6yuht6qr9wvn08wa9h24sj83w0psg85uvcdqcvkdyc89dkhcj26a2rm4n02eheuy6gjtj0y5unpq39l69duf6wq3mt4wsntcmwlcqj96sg397prck0n2wckqmkahjsauhwr7yfkqc4hzg3e9k6mgv2qmvdudtjxp3zkltavepwypdapmxx83xeqgmgqgfm8mfc8jyvxy45ky8l037vc0v024zj3kavzcmrk4afluvl5dc3k3nrvegng3p5pchcndfvhdca5a9wcpcp825c7np85eqp00vyldz0dpdsh3lp6fxd0nxex3x8uvgplg5g65prxxecaq4n7k5n69m8fcd5dc3ze7ukg76maa2csdkahu96qjqn3jta4znczwv46zkfsg77ne4zscpvvwsm4ptvjqy44nq0rvjhv0s9v7848zwe0tc4hxg8esl7zsawfyxhrdu564ljdm36t589ehjhlmxwcnw6ql44zxq2a4hleqvc86ncrsckj0qx2y53k5psea69q9szf7ue8dezawn5alnctz5h574a2yqsqqeqqp3vwp2shc90muav3g85dxnvssrjt7pq3d43cs62e4hfm6x05trt6tzs439"

    @Test
    fun sanitizeStripsBidiWhitespaceAndZeroWidth() {
        val raw = "  \u202E$staticTestnet\u200B\n  "
        assertEquals(staticTestnet, PayoutAddressRules.sanitize(raw))
        assertEquals("", PayoutAddressRules.sanitize("   \u200B "))
    }

    @Test
    fun defaultNetworkIsLiveWalletTestnetAndAcceptsV2Addresses() {
        assertEquals(ShieldedAddressValidator.LecNetwork.TESTNET, PayoutAddressRules.DEFAULT_NETWORK)
        assertTrue(PayoutAddressRules.isValid(staticTestnet))
        assertTrue(PayoutAddressRules.isValid(oneTimeTestnet))
        val v = PayoutAddressRules.validate(staticTestnet)
        assertTrue(v is ShieldedAddressValidator.Result.Valid)
        assertTrue((v as ShieldedAddressValidator.Result.Valid).format == "v2")
    }

    @Test
    fun rejectsWrongNetworkTransparentAndLegacyDevnetOnDefaultNetwork() {
        val wrongNet = PayoutAddressRules.validate(staticMainnet)
        assertTrue(wrongNet is ShieldedAddressValidator.Result.Invalid)
        assertEquals("E-0804", (wrongNet as ShieldedAddressValidator.Result.Invalid).code)
        assertTrue(wrongNet.message.contains("network_id"))

        val tu = PayoutAddressRules.validate("tu1q9xqjzgfpyysjzgfpyysjzgfpyysjzgfpyysada8aj")
        assertTrue(tu is ShieldedAddressValidator.Result.Invalid && tu.code == "E-0401")

        // Legacy unified v1 zud address is valid on DEVNET (existing pool flow) but not on
        // the default TESTNET network used by the one-tap deploy.
        assertFalse(PayoutAddressRules.isValid(legacyDevnet))
        assertTrue(
            PayoutAddressRules.isValid(legacyDevnet, ShieldedAddressValidator.LecNetwork.DEVNET),
        )
    }

    @Test
    fun maskNeverReturnsFullAddress() {
        val masked = PayoutAddressRules.mask(staticTestnet)
        assertTrue(masked.contains("…"))
        assertFalse(masked == staticTestnet)
        assertTrue(masked.startsWith(staticTestnet.take(10)))
        assertTrue(masked.endsWith(staticTestnet.takeLast(6)))
        assertEquals("—", PayoutAddressRules.mask(""))
    }
}
