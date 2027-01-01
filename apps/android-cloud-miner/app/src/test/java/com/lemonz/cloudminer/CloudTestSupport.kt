package com.lemonz.cloudminer

import com.lemonz.cloudminer.core.CloudHttpTransport
import com.lemonz.cloudminer.core.HttpResponse
import com.lemonz.cloudminer.core.JsonVal
import com.lemonz.cloudminer.core.OneTapBundle
import com.lemonz.cloudminer.core.OneTapBundles
import com.lemonz.cloudminer.core.arrayOrEmpty
import com.lemonz.cloudminer.core.fieldOrNull
import com.lemonz.cloudminer.core.strOrNull

/** Shared test doubles for the Cloud-LEC Phase 7 unit tests. */
object CloudTestSupport {
    const val ACCOUNT_ID = "0123456789abcdef0123456789abcdef"
    const val PROJECT_REF = "abcdefghij0123456789"
    const val GENESIS = "1111111111111111111111111111111111111111111111111111111111111111"
    const val PVK = "2222222222222222222222222222222222222222222222222222222222222222"
    /** Valid devnet `zud1…` shielded address (from tools/vectors.json). */
    const val DEVNET_ZU = "zud1q9zqz2cqexwc764ky7p0pds4e2vgw40ux4tcmxr2vzrnqkqfq8829vt80ekugcynprg3twzrlegegqjzqep6x9a6ahdyj5ff2ehy2xesg99h3a7k9ta38p7kdhwaucxcvqhzputsatmgpgc2wycz7hj966ny2zkng2rn3x2snj98glynnw4r4p5puvluuv8f45sy83xsm83dv28cedpqvktue3a37xyjpmmcuuddtq98d3stka7vhucua8y58uadh5nhfxu395we8cqs4xz5qsx6wfkdnyu5ymhjd48lkaza0vuc406xtdxs567s5xlr0j8gvcnsa7utwdkwj75mh8dzlv5r7q9g77wap3lfhec094wuu2t2rll4wwztq5829l3gv0hq905g5vd9rr8eymaheuj6xl8eg3ye5yhm4xzvpmz9cnpquwxtlzcktj3fmhsg5dhcxq7wwwjhcl3k3dxhv9c3826nl8rfeuj9r6ns94u905mkxqhp62zpl8p4thqf4jdrkku7j9djwnmdl0cxd0clshwe68na70ghlzpfug6sy650c4xfalw2wxjh4rtjr393qmxzkw94syk54zej0yuuslcvcuh5htlzctynhdagmyf3tkp8wxt0r7qk0kt0zeyp6rct20962mh9r03n2vyep93rne0mxkdqjwydh4v82j4s5v0yy02kuvkd0ex4a6rajwwtl203tm8jjc66tt87maputtxhwp40787mk5gs8wudgwgrmdpnph7x6sssqkmy0q93hpvpudjttgs654s2qhq0q0h0jzjwtjgcwj8z5zz34qs89jz5c30vd5gge8fkzjyk6g396t7wkdac8y4v3d8ztr93earpz02jsdvaggaz40y0nsac8pzrlr8ahwxlvqhaq5ntuyc446r0zx6qsd0kfnhdrm6rsg3yt6eey34rpzmd54hkpn3az48sykvccgked9rw4yqhp7fea3wwwk6ug29hstvvvv6tfjysgyc6zln8y3mzl0yt37h2ww90harfnp49y7fmkzse58hhm4ey7wdhjx0sheee5tyrznkpe2t87azfj4xncm006jy7mwdruaxeaawg34h05m6zsfmxg6n0fmgt3f5k0zkh4d95xns3jwagy27k3fyjdy9qvtft6pjhjngs34ytuzne55nchy7dxzuf94p3d0jkmuv9lm2ly9e9r80vxl5myys4s23y34jgwnu4a5cr0ynef8q5mrn4n8d4sj02pjlksatdelxfwzpcqk6aqgfxdlr5lsha894jcqg7m9pwx6a5lvhksa7f6uk3u3clegqql42yadtldwg9d8cgejmnz4w7y43untqy848wlsprq6rgqmd3p8xts0hufklunj3jqs7j8l8hj08dqjpvpgmfrmd7yynzk6406swrcuvzx3zcgxm2chrqwyw50tjamv4kxa3n0lv79qy6wny8vqyxzdplj7rgsend2gr39ta9t5ef30r7f6wm99ds57txpjclp80pf3fcr946qmcjm7wtdnjay59kjhl3a94hcgk9c3tsc6pkw9xdw3nsgfyfa4zcs7vztd46d57ds5e67ypuz3cum37h8llf8j540l5dy7yzzcl35325vlwdkvws6e94dl0djnug07j0asg8gk4wep5dag2dgcf6uec7tu2fj89e237m9vjhcxug66um02pv2ft5s0r5p8cj4cz5dx289xwp7wcm59lfh3q9pv4j7tw50eaxgevtkf3vgkclw8y569wkpv0rpmx2rewalgrwnnu249p85cdvpq220z8qt2r9pzzcqtr4zkzh5v5cy8a4edudzqgthskfrs2xdly4r2wy8rzf25mvv79l9uwsxqdp8ptsdcfweg9s9qpmrsyy5xpa7lha6qydd5jerw2pf9nmpuclswgfccacn8fut8ld0ac3r6a33qu4699gx22h4dfh3r2try08t2v2vpxyeuwyegk274l2suswwvl7vw2n0fttr8wqr6vhm8tymcv7a8nk96fsu3x4jj8uftssm3qmk9vtyrj72mv4rknwhvesuy7j82vfy9ry0encsu6yuht6qr9wvn08wa9h24sj83w0psg85uvcdqcvkdyc89dkhcj26a2rm4n02eheuy6gjtj0y5unpq39l69duf6wq3mt4wsntcmwlcqj96sg397prck0n2wckqmkahjsauhwr7yfkqc4hzg3e9k6mgv2qmvdudtjxp3zkltavepwypdapmxx83xeqgmgqgfm8mfc8jyvxy45ky8l037vc0v024zj3kavzcmrk4afluvl5dc3k3nrvegng3p5pchcndfvhdca5a9wcpcp825c7np85eqp00vyldz0dpdsh3lp6fxd0nxex3x8uvgplg5g65prxxecaq4n7k5n69m8fcd5dc3ze7ukg76maa2csdkahu96qjqn3jta4znczwv46zkfsg77ne4zscpvvwsm4ptvjqy44nq0rvjhv0s9v7848zwe0tc4hxg8esl7zsawfyxhrdu564ljdm36t589ehjhlmxwcnw6ql44zxq2a4hleqvc86ncrsckj0qx2y53k5psea69q9szf7ue8dezawn5alnctz5h574a2yqsqqeqqp3vwp2shc90muav3g85dxnvssrjt7pq3d43cs62e4hfm6x05trt6tzs439"

    data class RecordedCall(
        val method: String,
        val url: String,
        val headers: Map<String, String>,
        val body: ByteArray?,
        val authUsed: String?,
    )

    class FakeTransport(
        private val responder: (RecordedCall) -> HttpResponse,
    ) : CloudHttpTransport {
        val calls = ArrayList<RecordedCall>()
        var failWith: Exception? = null

        override fun execute(
            method: String,
            url: String,
            headers: Map<String, String>,
            body: ByteArray?,
            authorization: CharArray?,
        ): HttpResponse {
            val call = RecordedCall(
                method = method,
                url = url,
                headers = headers.toMap(),
                body = body?.copyOf(),
                authUsed = authorization?.let { String(it) },
            )
            calls.add(call)
            failWith?.let { throw it }
            return responder(call)
        }
    }

    fun json(status: Int, body: String, headers: Map<String, String> = emptyMap()): HttpResponse =
        HttpResponse(status, headers.mapKeys { it.key.lowercase() }, body.toByteArray(Charsets.UTF_8))

    fun cfOk(resultJson: String): HttpResponse =
        json(200, "{\"success\":true,\"errors\":[],\"messages\":[],\"result\":$resultJson}")

    fun cfErr(status: Int, code: Int, message: String): HttpResponse =
        json(status, "{\"success\":false,\"errors\":[{\"code\":$code,\"message\":\"$message\"}],\"messages\":[],\"result\":null}")

    fun bodyText(call: RecordedCall): String = String(call.body ?: ByteArray(0), Charsets.UTF_8)

    fun parseJsonBody(call: RecordedCall): JsonVal =
        JsonVal.parse(String(call.body ?: ByteArray(0), Charsets.UTF_8))

    /**
     * Minimal, self-consistent one-tap bundle fixture (manifest + module bytes) used by
     * OneTapBundlesTest and DeployServiceTest.
     */
    class BundleFixture(
        val nodeWorker: ByteArray = "export default { fetch() { return new Response('node'); } };".toByteArray(Charsets.UTF_8),
        val gateWasm: ByteArray = byteArrayOf(0x00, 0x61, 0x73, 0x6d, 0x01, 0x00, 0x00, 0x00),
        val minerWorker: ByteArray = "export default { fetch() { return new Response('miner'); } };".toByteArray(Charsets.UTF_8),
        val statements: List<String> = listOf(
            "CREATE TABLE IF NOT EXISTS public.epochs (id INT);",
            "DO \$\$ BEGIN PERFORM 1; END \$\$;",
        ),
    ) {
        val manifestJson: String = buildManifest()
        val assets: Map<String, ByteArray> = mapOf(
            "node/worker.mjs" to nodeWorker,
            "node/gate.wasm" to gateWasm,
            "miner/worker.mjs" to minerWorker,
        )
        val manifestSha256: String = OneTapBundles.sha256Hex(manifestJson.toByteArray(Charsets.UTF_8))
        val bundle: OneTapBundle by lazy {
            OneTapBundles.parse(manifestJson, { assets[it] }, manifestSha256)
        }

        private fun fileEntry(path: String, part: String, contentType: String, bytes: ByteArray): JsonVal =
            JsonVal.obj(
                "name" to JsonVal.str(path),
                "part" to JsonVal.str(part),
                "content_type" to JsonVal.str(contentType),
                "sha256" to JsonVal.str(OneTapBundles.sha256Hex(bytes)),
                "size" to JsonVal.num(bytes.size.toLong()),
            )

        private fun textBinding(name: String, text: String): JsonVal =
            JsonVal.obj(
                "type" to JsonVal.str("plain_text"),
                "name" to JsonVal.str(name),
                "text" to JsonVal.str(text),
            )

        private fun buildManifest(): String {
            val nodeBindings = JsonVal.Arr(
                listOf(
                    JsonVal.obj(
                        "type" to JsonVal.str("durable_object_namespace"),
                        "name" to JsonVal.str("CHAIN_DO"),
                        "class_name" to JsonVal.str("ChainDO"),
                    ),
                    textBinding("CHAIN_ID", "lec-cloud-1"),
                    textBinding("GENESIS_HASH", GENESIS),
                    textBinding("PVK_SHA256", PVK),
                    textBinding("EXPECTED_PVK_SHA256", PVK),
                    textBinding("CIRCUIT_VERSION", "3"),
                    textBinding("SHIELDED_ONLY_HEIGHT", "30"),
                    textBinding("TESTNET_FAUCET_ENABLED", "1"),
                    textBinding("CHAIN_DO_NAME", "\${CHAIN_DO_NAME}"),
                    textBinding("LEC_STORAGE", "\${LEC_STORAGE}"),
                    textBinding("NODE_PUBLIC_URL", "\${NODE_PUBLIC_URL}"),
                    textBinding("LEASE_CEILING_RATIO", "\${LEASE_CEILING_RATIO}"),
                    textBinding("PEERS_JSON", "\${PEERS_JSON}"),
                    textBinding("PEERS_REGISTRY_URL", "\${PEERS_REGISTRY_URL}"),
                    textBinding("BOOTSTRAP_PEERS", "https://lec-edge.lemonz-chain.workers.dev"),
                    textBinding("FAUCET_OPERATOR_PUBKEY", "16b75d8c7bac49a17bac3bdf5694545343565cf6e2631f128d3a78d6cb18726b"),
                ),
            )
            val minerBindings = JsonVal.Arr(
                listOf(
                    textBinding("CHAIN_ID", "lec-cloud-1"),
                    textBinding("NETWORK_ID", "1"),
                    textBinding("EXPECTED_GENESIS_HASH", GENESIS),
                    textBinding("EXPECTED_PVK_SHA256", PVK),
                    textBinding("CIRCUIT_VERSION", "3"),
                    textBinding("PAYOUT_ADDR_HASH", "\${PAYOUT_ADDR_HASH}"),
                    textBinding("MINER_PK", "\${MINER_PK}"),
                    textBinding("MINER_ID", "\${MINER_ID}"),
                    textBinding("HASHES_PER_INVOCATION", "96"),
                    textBinding("CPU_GUARD_MS", "6"),
                    textBinding("ALARM_BOOST", "\${ALARM_BOOST}"),
                    textBinding("PEERS_JSON", "\${PEERS_JSON}"),
                    textBinding("PEERS_REGISTRY_URL", "\${PEERS_REGISTRY_URL}"),
                ),
            )
            val sqlJoined = statements.joinToString("\n").toByteArray(Charsets.UTF_8)
            val migrations = JsonVal.Arr(
                listOf(
                    JsonVal.obj(
                        "file" to JsonVal.str("001_archive_schema.sql"),
                        "sha256" to JsonVal.str(OneTapBundles.sha256Hex(sqlJoined)),
                        "statements" to JsonVal.Arr(statements.map { JsonVal.str(it) }),
                    ),
                ),
            )
            val node = JsonVal.obj(
                "main_module" to JsonVal.str("worker.mjs"),
                "schedule" to JsonVal.str("*/15 * * * *"),
                "files" to JsonVal.Arr(
                    listOf(
                        fileEntry("node/worker.mjs", "worker.mjs", "application/javascript+module", nodeWorker),
                        fileEntry("node/gate.wasm", "gate.wasm", "application/wasm", gateWasm),
                    ),
                ),
                "bindings" to nodeBindings,
                "migrations" to JsonVal.obj(
                    "new_tag" to JsonVal.str("v1"),
                    "new_sqlite_classes" to JsonVal.Arr(listOf(JsonVal.str("ChainDO"))),
                ),
            )
            val miner = JsonVal.obj(
                "main_module" to JsonVal.str("worker.mjs"),
                "schedule" to JsonVal.str("* * * * *"),
                "files" to JsonVal.Arr(
                    listOf(fileEntry("miner/worker.mjs", "worker.mjs", "application/javascript+module", minerWorker)),
                ),
                "bindings" to minerBindings,
                "alarm_boost" to JsonVal.obj(
                    "schedule" to JsonVal.str("*/15 * * * *"),
                    "migrations" to JsonVal.obj(
                        "new_tag" to JsonVal.str("v1"),
                        "new_sqlite_classes" to JsonVal.Arr(listOf(JsonVal.str("MinerDO"))),
                    ),
                    "extra_bindings" to JsonVal.Arr(
                        listOf(
                            JsonVal.obj(
                                "type" to JsonVal.str("durable_object_namespace"),
                                "name" to JsonVal.str("MINER_DO"),
                                "class_name" to JsonVal.str("MinerDO"),
                            ),
                        ),
                    ),
                ),
            )
            val root = JsonVal.obj(
                "schema" to JsonVal.num(1),
                "version" to JsonVal.str("1.0.0-test"),
                "chain_id" to JsonVal.str("lec-cloud-1"),
                "network_id" to JsonVal.str("1"),
                "genesis_hash" to JsonVal.str(GENESIS),
                "pvk_sha256" to JsonVal.str(PVK),
                "circuit_version" to JsonVal.num(3),
                "compatibility_date" to JsonVal.str("2026-12-01"),
                "compatibility_flags" to JsonVal.Arr(
                    listOf(
                        JsonVal.str("webcrypto_ed25519_spec_verify"),
                        JsonVal.str("webcrypto_modern_algorithms"),
                        JsonVal.str("wasm_source_url_support"),
                    ),
                ),
                "node" to node,
                "miner" to miner,
                "migrations" to migrations,
            )
            return root.encode()
        }
    }

    fun bindingText(metadata: JsonVal, name: String): String? {
        val bindings = metadata.fieldOrNull("bindings")?.let { (it as? JsonVal.Arr)?.items } ?: emptyList()
        for (b in bindings) {
            val o = b as? JsonVal.Obj ?: continue
            if (o.strOrNull("name") == name) return o.strOrNull("text")
        }
        return null
    }

    @Suppress("unused")
    private fun unusedHelpers(v: JsonVal): List<JsonVal> = v.arrayOrEmpty("bindings")
}
