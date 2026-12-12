// EXAMPLE-ONLY regenerated fixtures from qorhub_loop on main (not live logs).
window.QORHUB_FIXTURES = {
  "example_only": true,
  "schema_version": "qorhub.log.v0.5",
  "generator_commit": "0a1249e29c36e6402c8ec146b7b00f5cc50b1724",
  "loop_tree_sha": "c13ae99f416ec5da2247fe337022716482f2e581",
  "scenarios": {
    "happy": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        },
        {
          "body": {
            "builder_vendor": "VENDOR_B",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "build_commit",
          "idempotency_key": "382a374b664c53f6826bc1ef4df06ed66433c8a117fa08f447ace9189bfdcb0b",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 5,
          "sig": "78120c31d156821065928a910118003a208c43621048a1e2af8d6ce4374b921d9b2efac09c1599cbc8ee14139b026fc2df27c9be954468921a8dec9c73f97109",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952200000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "RUNNER_SANDBOX",
            "review_commit_seq": null,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "84c0853960d903a1b46ecc861b371c4ea25c11318967adf03589f4b2f3d2f353",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 6,
          "sig": "9f632ad085759b599507a6f7c7ecdfb4f79c19205c9b26fb3bb7a57d8991b759b3a118e9ecccb5377dce7456e48a3991b923052a29772bc6a4df2e643dbb510c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952260000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "37ed512d6c289b8253563895d6cb7e883435f7a2bf7146fd17505dcb6ba33514",
            "commit": "3333333333333333333333333333333333333333",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 0,
            "new_error": 0,
            "new_pass": 9,
            "per_test_results_sha256": "213261fafa5ff5fada7caa47ae3989b7ca8a0767bd79ccb9eecb67780836f754",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": null,
            "target": "BUILD",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "tests_run",
          "idempotency_key": "43c8b4a066c7c944122868772df2b1a07577acf0ee8ac7dc5cccc8736572cf72",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 7,
          "sig": "0a99a4d1714e130c4b42c0d3a3d260f7acbf4eaa0e1ca2d12f8d2a2c56ee55a9b7fd67097b70d490642945c95f06bb0d1078eab6976ee4e4844fc845e7fb740c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952500000
        },
        {
          "body": {
            "ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "padded_bytes": 4096,
            "padded_plaintext_sha256": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9"
          },
          "entry_type": "submit_result",
          "idempotency_key": "ccb8cd4a5384f0e831408bce224cd138dabc41321a7ff2963884333013525e8d",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 8,
          "sig": "da3e63598c02712b6079827b091858c427e0278b9279d8b761f1180fac8b984ccad1550cc1addc1c9c075de4d208b628b6212ad893c7eb4ef730718a31d2a208",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952560000
        },
        {
          "body": {
            "client_mode": "PUSH",
            "expires_at_ms": 1795956200000,
            "heartbeat_ms": 900000,
            "holder_platform": "API_FRAMEWORK_Z",
            "holder_role": "REVIEWER-C",
            "lease_token_id": "LT-00000000000000d4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "c32fb57c7b5b175ac42f0e19ccab4b819bdb49e04e29d61b2bd5e4507edbdbf8",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 9,
          "sig": "4a330926387e26ee0c44979b67ae19e8dca8e967f13c62ea42693da74e224d49285036d33db8c2c3fda7fded22ee85627a5a07e23b041a4cddd075b7c5c6700d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952600000
        },
        {
          "body": {
            "author_ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "findings_ciphertext_sha256": "696013a909c8b7764cc5451f9715007418004efdca1d5862387e148ea74807a2",
            "findings_padded_sha256": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "lease_token_id": "LT-00000000000000d4",
            "reviewer_vendor": "VENDOR_C",
            "submit_seq": 8
          },
          "entry_type": "review_commit",
          "idempotency_key": "f128763b181fb0a3097b5f6966dd749445bc334aff9c8e5caa304bfd67297f9c",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 10,
          "sig": "bf5636790da972b4cd9a573c346c30f6f283011f07fc9ca1d4a6cd64b121ff115344b93ba12ed0d1645f29e5a0ecf07f1ba969646d7837b73330c3a3852ea802",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953000000
        },
        {
          "body": {
            "author_padded_sha256_recomputed": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9",
            "findings_padded_sha256_recomputed": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "review_commit_seq": 10,
            "submit_seq": 8,
            "verdict": "PASS"
          },
          "entry_type": "reveal",
          "idempotency_key": "090e72577d9a34bd841f6b0f2a13cecfb8d5ec453cd62d3979af4419db15282f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 11,
          "sig": "1f79c45488dcb6c854d026f89adce714c8f6e44009f99d5312a248c7a360cc5f7aad5cbb252a33a33a7e6db51b4937d98506f6b746f6a01eb2632184231f2e0d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953060000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "REVIEWER",
            "review_commit_seq": 10,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "2da1180fa90f2bb88949395af613bfce0348ffa3e57fb366d5bfc754c14fac06",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 12,
          "sig": "f847f0fcc64a7f7a4e93c6bc1e8de3455b2d06f4a664f42e088700e179ee46344b06572dc517b3a15974dda602ad5e28bd435e42b66942a03feb8d3c8669030d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953070000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "reviewer_vendor": "VENDOR_C",
            "stub_checked": true,
            "tests_reveal_seq": 12,
            "verdict": "PASS"
          },
          "entry_type": "adequacy_review",
          "idempotency_key": "636995d7cc591b15e0c90ecd22841e4e73e01a7427545a91c8ed826c9b9c7e2a",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": null,
          "prev_hash": "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 13,
          "sig": "1a8e5ce32355cc067e29497e1d49adfc6a1a4675ded2e9b6b711be2461c982ed952850a1bd3d2e231d4b9320f7bbba49c2dfbf51cd0f10c8cfbf7755e113580a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953100000
        },
        {
          "body": {
            "base_commit": "1111111111111111111111111111111111111111",
            "baseline_commit": "1111111111111111111111111111111111111111",
            "commit": "3333333333333333333333333333333333333333",
            "counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "cumulative_counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "fingerprinter_version": "fp.v0.3",
            "prev_blast_seq": null,
            "rule_version": "blast.v0.3",
            "task_kind": "BUGFIX",
            "violations": []
          },
          "entry_type": "blast_radius",
          "idempotency_key": "e55993686ffaa8c6a209ac0888fb5571bc3d99a3e599ebe3ffc132a50a8a5267",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 14,
          "sig": "f670077b459d6c0e84f8ab7b50118c981945b4f6121767e23960874f284bc9a704e3034726f82fec7b1e1bcd6d9c427784575663a72ecfee78f90aaa4ee11d04",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953120000
        },
        {
          "body": {
            "commit": "3333333333333333333333333333333333333333",
            "decision": "ADVANCE",
            "input_seqs": [
              0,
              1,
              2,
              3,
              4,
              5,
              6,
              7,
              8,
              9,
              10,
              11,
              12,
              13,
              14
            ],
            "needs_approval": true,
            "reasons": [
              "ALL_CHECKS_TRUE"
            ],
            "rule_version": "gate.v0.4"
          },
          "entry_type": "gate_decision",
          "idempotency_key": "9fb934e7997c2067db6fa826480520a505de949c7dd745714c0f44bb536b3a19",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 15,
          "sig": "adf354279e5f0e2b93f0f46b1fa992ca14b298eb865039a43d93c077441474d1b90cf002752f6898bf24610c2282b999b2f0b880e0c09c4633438974e75b360a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953180000
        },
        {
          "body": {
            "fields": {
              "action": "MERGE",
              "adequacy_review_entry_sha256": "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
              "base_commit": "1111111111111111111111111111111111111111",
              "blast_radius_entry_sha256": "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
              "commit": "3333333333333333333333333333333333333333",
              "log_head_seq": 15,
              "log_head_sha256": "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
              "nonce": "dddddddddddddddddddddddddddddddd",
              "repo": "example-org/example-repo",
              "reveal_entry_sha256": "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
              "spend_cap_cents": 0,
              "target_ref": "refs/heads/main",
              "task_id": "TASK-EX4",
              "task_kind": "BUGFIX",
              "tests_run_entry_sha256": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
              "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
              "valid_until_ms": 1795956000000
            },
            "fields_digest": "551bce090f3927f322b6809d26b520028724c7b45fac6841bd7335f92a80058e",
            "webauthn": {
              "alg": -8,
              "authenticator_data": "XkUwuGZsUU-YkAZdBEvuDTuIVcZHezyUEp5h7xrsX5wFAAAAAQ",
              "client_data_json": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiVlJ2T0NRODVKX01pdG9DZEpyVWdBb2NreDdSZnJHaEJ2WE0xLVNxQUJZNCIsIm9yaWdpbiI6Imh0dHBzOi8vZGVzay5leGFtcGxlIn0",
              "credential_id": "EXAMPLE-CRED-w",
              "signature": "lcWoxPC_ZF67U-Z_0U3PfjHcgJBXCX1APeqG2w5km2X1wUcK2GWmMtddAoUJAPR6Zgr7I0a0yN09he_xNg2rAA"
            }
          },
          "entry_type": "approval",
          "idempotency_key": "7c88a42c6d0a657169e6698c654edf8f36798cda4eea5653d80e894ca424313d",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 16,
          "sig": "ad75ab2b791549622a345048063d2eea2175b702e2d8363854919a3fd1e94306cb57ab2885983da8aabf7f40cf26d850a5134a08557291b3aa419b006ec99404",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953600000
        },
        {
          "body": {
            "approval_seq": 16,
            "merged_commit": "3333333333333333333333333333333333333333",
            "method": "FAST_FORWARD",
            "target_head_before": "1111111111111111111111111111111111111111",
            "target_ref": "refs/heads/main"
          },
          "entry_type": "advance",
          "idempotency_key": "bb64353a10ab509353b6a1b722adeb99e0fc3917ba08d415e908b7dee5b0843a",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "e4758c87cc44902b49abb6f69385f8d583e2f198555d8d918a1e7e451645c493",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 17,
          "sig": "ee4ea77c4f244b8bb3d5be42fcd66013cfff7d74a2ab104d9bbe5e4057524c0dc3fceefd9e82f37923e4a81ac76d8aef69afbb533fa6417a4cfa555afc04a403",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953660000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
        "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
        "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
        "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
        "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
        "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
        "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
        "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
        "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
        "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
        "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
        "e4758c87cc44902b49abb6f69385f8d583e2f198555d8d918a1e7e451645c493",
        "87360605dfbcfbe37f95b4fc92b867d9f58e658f3519e44ba7ecd5b044d90ae1"
      ],
      "summary": {
        "checker_exit": 0,
        "checker_verdict": "ACCEPT",
        "entry_count": 18,
        "last_entry_type": "advance",
        "log_head": "17:87360605dfbcfbe37f95b4fc92b867d9f58e658f3519e44ba7ecd5b044d90ae1",
        "log_relpath": "log.jsonl",
        "refusal_reason": null,
        "scenario": "happy",
        "steps_relpath": "steps.jsonl",
        "task_codes": [
          []
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": false
      },
      "steps": [
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "trust_root",
          "seq": 0
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "task_open",
          "seq": 1
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "tests_sealed",
          "seq": 2
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "tests_run",
          "seq": 3
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "lease_grant",
          "seq": 4
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "build_commit",
          "seq": 5
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "tests_reveal",
          "seq": 6
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "tests_run",
          "seq": 7
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "submit_result",
          "seq": 8
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "lease_grant",
          "seq": 9
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "review_commit",
          "seq": 10
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "reveal",
          "seq": 11
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "tests_reveal",
          "seq": 12
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "adequacy_review",
          "seq": 13
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "blast_radius",
          "seq": 14
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "gate_decision",
          "seq": 15
        },
        {
          "checker_exit": 12,
          "checker_verdict": "INCOMPLETE",
          "entry_type": "approval",
          "seq": 16
        },
        {
          "checker_exit": 0,
          "checker_verdict": "ACCEPT",
          "entry_type": "advance",
          "seq": 17
        }
      ]
    },
    "prefix": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        },
        {
          "body": {
            "builder_vendor": "VENDOR_B",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "build_commit",
          "idempotency_key": "382a374b664c53f6826bc1ef4df06ed66433c8a117fa08f447ace9189bfdcb0b",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 5,
          "sig": "78120c31d156821065928a910118003a208c43621048a1e2af8d6ce4374b921d9b2efac09c1599cbc8ee14139b026fc2df27c9be954468921a8dec9c73f97109",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952200000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5"
      ],
      "summary": {
        "checker_exit": 12,
        "checker_verdict": "INCOMPLETE",
        "entry_count": 6,
        "last_entry_type": "build_commit",
        "log_head": "5:971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
        "log_relpath": "log.jsonl",
        "refusal_reason": null,
        "scenario": "prefix",
        "steps_relpath": null,
        "task_codes": [
          []
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": false
      },
      "steps": null
    },
    "no-approval": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        },
        {
          "body": {
            "builder_vendor": "VENDOR_B",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "build_commit",
          "idempotency_key": "382a374b664c53f6826bc1ef4df06ed66433c8a117fa08f447ace9189bfdcb0b",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 5,
          "sig": "78120c31d156821065928a910118003a208c43621048a1e2af8d6ce4374b921d9b2efac09c1599cbc8ee14139b026fc2df27c9be954468921a8dec9c73f97109",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952200000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "RUNNER_SANDBOX",
            "review_commit_seq": null,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "84c0853960d903a1b46ecc861b371c4ea25c11318967adf03589f4b2f3d2f353",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 6,
          "sig": "9f632ad085759b599507a6f7c7ecdfb4f79c19205c9b26fb3bb7a57d8991b759b3a118e9ecccb5377dce7456e48a3991b923052a29772bc6a4df2e643dbb510c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952260000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "37ed512d6c289b8253563895d6cb7e883435f7a2bf7146fd17505dcb6ba33514",
            "commit": "3333333333333333333333333333333333333333",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 0,
            "new_error": 0,
            "new_pass": 9,
            "per_test_results_sha256": "213261fafa5ff5fada7caa47ae3989b7ca8a0767bd79ccb9eecb67780836f754",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": null,
            "target": "BUILD",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "tests_run",
          "idempotency_key": "43c8b4a066c7c944122868772df2b1a07577acf0ee8ac7dc5cccc8736572cf72",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 7,
          "sig": "0a99a4d1714e130c4b42c0d3a3d260f7acbf4eaa0e1ca2d12f8d2a2c56ee55a9b7fd67097b70d490642945c95f06bb0d1078eab6976ee4e4844fc845e7fb740c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952500000
        },
        {
          "body": {
            "ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "padded_bytes": 4096,
            "padded_plaintext_sha256": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9"
          },
          "entry_type": "submit_result",
          "idempotency_key": "ccb8cd4a5384f0e831408bce224cd138dabc41321a7ff2963884333013525e8d",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 8,
          "sig": "da3e63598c02712b6079827b091858c427e0278b9279d8b761f1180fac8b984ccad1550cc1addc1c9c075de4d208b628b6212ad893c7eb4ef730718a31d2a208",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952560000
        },
        {
          "body": {
            "client_mode": "PUSH",
            "expires_at_ms": 1795956200000,
            "heartbeat_ms": 900000,
            "holder_platform": "API_FRAMEWORK_Z",
            "holder_role": "REVIEWER-C",
            "lease_token_id": "LT-00000000000000d4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "c32fb57c7b5b175ac42f0e19ccab4b819bdb49e04e29d61b2bd5e4507edbdbf8",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 9,
          "sig": "4a330926387e26ee0c44979b67ae19e8dca8e967f13c62ea42693da74e224d49285036d33db8c2c3fda7fded22ee85627a5a07e23b041a4cddd075b7c5c6700d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952600000
        },
        {
          "body": {
            "author_ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "findings_ciphertext_sha256": "696013a909c8b7764cc5451f9715007418004efdca1d5862387e148ea74807a2",
            "findings_padded_sha256": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "lease_token_id": "LT-00000000000000d4",
            "reviewer_vendor": "VENDOR_C",
            "submit_seq": 8
          },
          "entry_type": "review_commit",
          "idempotency_key": "f128763b181fb0a3097b5f6966dd749445bc334aff9c8e5caa304bfd67297f9c",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 10,
          "sig": "bf5636790da972b4cd9a573c346c30f6f283011f07fc9ca1d4a6cd64b121ff115344b93ba12ed0d1645f29e5a0ecf07f1ba969646d7837b73330c3a3852ea802",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953000000
        },
        {
          "body": {
            "author_padded_sha256_recomputed": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9",
            "findings_padded_sha256_recomputed": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "review_commit_seq": 10,
            "submit_seq": 8,
            "verdict": "PASS"
          },
          "entry_type": "reveal",
          "idempotency_key": "090e72577d9a34bd841f6b0f2a13cecfb8d5ec453cd62d3979af4419db15282f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 11,
          "sig": "1f79c45488dcb6c854d026f89adce714c8f6e44009f99d5312a248c7a360cc5f7aad5cbb252a33a33a7e6db51b4937d98506f6b746f6a01eb2632184231f2e0d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953060000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "REVIEWER",
            "review_commit_seq": 10,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "2da1180fa90f2bb88949395af613bfce0348ffa3e57fb366d5bfc754c14fac06",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 12,
          "sig": "f847f0fcc64a7f7a4e93c6bc1e8de3455b2d06f4a664f42e088700e179ee46344b06572dc517b3a15974dda602ad5e28bd435e42b66942a03feb8d3c8669030d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953070000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "reviewer_vendor": "VENDOR_C",
            "stub_checked": true,
            "tests_reveal_seq": 12,
            "verdict": "PASS"
          },
          "entry_type": "adequacy_review",
          "idempotency_key": "636995d7cc591b15e0c90ecd22841e4e73e01a7427545a91c8ed826c9b9c7e2a",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": null,
          "prev_hash": "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 13,
          "sig": "1a8e5ce32355cc067e29497e1d49adfc6a1a4675ded2e9b6b711be2461c982ed952850a1bd3d2e231d4b9320f7bbba49c2dfbf51cd0f10c8cfbf7755e113580a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953100000
        },
        {
          "body": {
            "base_commit": "1111111111111111111111111111111111111111",
            "baseline_commit": "1111111111111111111111111111111111111111",
            "commit": "3333333333333333333333333333333333333333",
            "counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "cumulative_counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "fingerprinter_version": "fp.v0.3",
            "prev_blast_seq": null,
            "rule_version": "blast.v0.3",
            "task_kind": "BUGFIX",
            "violations": []
          },
          "entry_type": "blast_radius",
          "idempotency_key": "e55993686ffaa8c6a209ac0888fb5571bc3d99a3e599ebe3ffc132a50a8a5267",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 14,
          "sig": "f670077b459d6c0e84f8ab7b50118c981945b4f6121767e23960874f284bc9a704e3034726f82fec7b1e1bcd6d9c427784575663a72ecfee78f90aaa4ee11d04",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953120000
        },
        {
          "body": {
            "commit": "3333333333333333333333333333333333333333",
            "decision": "ADVANCE",
            "input_seqs": [
              0,
              1,
              2,
              3,
              4,
              5,
              6,
              7,
              8,
              9,
              10,
              11,
              12,
              13,
              14
            ],
            "needs_approval": true,
            "reasons": [
              "ALL_CHECKS_TRUE"
            ],
            "rule_version": "gate.v0.4"
          },
          "entry_type": "gate_decision",
          "idempotency_key": "9fb934e7997c2067db6fa826480520a505de949c7dd745714c0f44bb536b3a19",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 15,
          "sig": "adf354279e5f0e2b93f0f46b1fa992ca14b298eb865039a43d93c077441474d1b90cf002752f6898bf24610c2282b999b2f0b880e0c09c4633438974e75b360a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953180000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
        "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
        "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
        "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
        "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
        "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
        "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
        "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
        "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
        "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
        "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08"
      ],
      "summary": {
        "checker_exit": 12,
        "checker_verdict": "INCOMPLETE",
        "entry_count": 16,
        "last_entry_type": "gate_decision",
        "log_head": "15:4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
        "log_relpath": "log.jsonl",
        "refusal_reason": "candidate introduces disallowed HOLD",
        "scenario": "no-approval",
        "steps_relpath": null,
        "task_codes": [
          []
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": true
      },
      "steps": null
    },
    "wrong-commit-approval": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        },
        {
          "body": {
            "builder_vendor": "VENDOR_B",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "build_commit",
          "idempotency_key": "382a374b664c53f6826bc1ef4df06ed66433c8a117fa08f447ace9189bfdcb0b",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 5,
          "sig": "78120c31d156821065928a910118003a208c43621048a1e2af8d6ce4374b921d9b2efac09c1599cbc8ee14139b026fc2df27c9be954468921a8dec9c73f97109",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952200000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "RUNNER_SANDBOX",
            "review_commit_seq": null,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "84c0853960d903a1b46ecc861b371c4ea25c11318967adf03589f4b2f3d2f353",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 6,
          "sig": "9f632ad085759b599507a6f7c7ecdfb4f79c19205c9b26fb3bb7a57d8991b759b3a118e9ecccb5377dce7456e48a3991b923052a29772bc6a4df2e643dbb510c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952260000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "37ed512d6c289b8253563895d6cb7e883435f7a2bf7146fd17505dcb6ba33514",
            "commit": "3333333333333333333333333333333333333333",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 0,
            "new_error": 0,
            "new_pass": 9,
            "per_test_results_sha256": "213261fafa5ff5fada7caa47ae3989b7ca8a0767bd79ccb9eecb67780836f754",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": null,
            "target": "BUILD",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "tests_run",
          "idempotency_key": "43c8b4a066c7c944122868772df2b1a07577acf0ee8ac7dc5cccc8736572cf72",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 7,
          "sig": "0a99a4d1714e130c4b42c0d3a3d260f7acbf4eaa0e1ca2d12f8d2a2c56ee55a9b7fd67097b70d490642945c95f06bb0d1078eab6976ee4e4844fc845e7fb740c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952500000
        },
        {
          "body": {
            "ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "padded_bytes": 4096,
            "padded_plaintext_sha256": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9"
          },
          "entry_type": "submit_result",
          "idempotency_key": "ccb8cd4a5384f0e831408bce224cd138dabc41321a7ff2963884333013525e8d",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 8,
          "sig": "da3e63598c02712b6079827b091858c427e0278b9279d8b761f1180fac8b984ccad1550cc1addc1c9c075de4d208b628b6212ad893c7eb4ef730718a31d2a208",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952560000
        },
        {
          "body": {
            "client_mode": "PUSH",
            "expires_at_ms": 1795956200000,
            "heartbeat_ms": 900000,
            "holder_platform": "API_FRAMEWORK_Z",
            "holder_role": "REVIEWER-C",
            "lease_token_id": "LT-00000000000000d4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "c32fb57c7b5b175ac42f0e19ccab4b819bdb49e04e29d61b2bd5e4507edbdbf8",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 9,
          "sig": "4a330926387e26ee0c44979b67ae19e8dca8e967f13c62ea42693da74e224d49285036d33db8c2c3fda7fded22ee85627a5a07e23b041a4cddd075b7c5c6700d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952600000
        },
        {
          "body": {
            "author_ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "findings_ciphertext_sha256": "696013a909c8b7764cc5451f9715007418004efdca1d5862387e148ea74807a2",
            "findings_padded_sha256": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "lease_token_id": "LT-00000000000000d4",
            "reviewer_vendor": "VENDOR_C",
            "submit_seq": 8
          },
          "entry_type": "review_commit",
          "idempotency_key": "f128763b181fb0a3097b5f6966dd749445bc334aff9c8e5caa304bfd67297f9c",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 10,
          "sig": "bf5636790da972b4cd9a573c346c30f6f283011f07fc9ca1d4a6cd64b121ff115344b93ba12ed0d1645f29e5a0ecf07f1ba969646d7837b73330c3a3852ea802",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953000000
        },
        {
          "body": {
            "author_padded_sha256_recomputed": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9",
            "findings_padded_sha256_recomputed": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "review_commit_seq": 10,
            "submit_seq": 8,
            "verdict": "PASS"
          },
          "entry_type": "reveal",
          "idempotency_key": "090e72577d9a34bd841f6b0f2a13cecfb8d5ec453cd62d3979af4419db15282f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 11,
          "sig": "1f79c45488dcb6c854d026f89adce714c8f6e44009f99d5312a248c7a360cc5f7aad5cbb252a33a33a7e6db51b4937d98506f6b746f6a01eb2632184231f2e0d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953060000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "REVIEWER",
            "review_commit_seq": 10,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "2da1180fa90f2bb88949395af613bfce0348ffa3e57fb366d5bfc754c14fac06",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 12,
          "sig": "f847f0fcc64a7f7a4e93c6bc1e8de3455b2d06f4a664f42e088700e179ee46344b06572dc517b3a15974dda602ad5e28bd435e42b66942a03feb8d3c8669030d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953070000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "reviewer_vendor": "VENDOR_C",
            "stub_checked": true,
            "tests_reveal_seq": 12,
            "verdict": "PASS"
          },
          "entry_type": "adequacy_review",
          "idempotency_key": "636995d7cc591b15e0c90ecd22841e4e73e01a7427545a91c8ed826c9b9c7e2a",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": null,
          "prev_hash": "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 13,
          "sig": "1a8e5ce32355cc067e29497e1d49adfc6a1a4675ded2e9b6b711be2461c982ed952850a1bd3d2e231d4b9320f7bbba49c2dfbf51cd0f10c8cfbf7755e113580a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953100000
        },
        {
          "body": {
            "base_commit": "1111111111111111111111111111111111111111",
            "baseline_commit": "1111111111111111111111111111111111111111",
            "commit": "3333333333333333333333333333333333333333",
            "counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "cumulative_counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "fingerprinter_version": "fp.v0.3",
            "prev_blast_seq": null,
            "rule_version": "blast.v0.3",
            "task_kind": "BUGFIX",
            "violations": []
          },
          "entry_type": "blast_radius",
          "idempotency_key": "e55993686ffaa8c6a209ac0888fb5571bc3d99a3e599ebe3ffc132a50a8a5267",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 14,
          "sig": "f670077b459d6c0e84f8ab7b50118c981945b4f6121767e23960874f284bc9a704e3034726f82fec7b1e1bcd6d9c427784575663a72ecfee78f90aaa4ee11d04",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953120000
        },
        {
          "body": {
            "commit": "3333333333333333333333333333333333333333",
            "decision": "ADVANCE",
            "input_seqs": [
              0,
              1,
              2,
              3,
              4,
              5,
              6,
              7,
              8,
              9,
              10,
              11,
              12,
              13,
              14
            ],
            "needs_approval": true,
            "reasons": [
              "ALL_CHECKS_TRUE"
            ],
            "rule_version": "gate.v0.4"
          },
          "entry_type": "gate_decision",
          "idempotency_key": "9fb934e7997c2067db6fa826480520a505de949c7dd745714c0f44bb536b3a19",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 15,
          "sig": "adf354279e5f0e2b93f0f46b1fa992ca14b298eb865039a43d93c077441474d1b90cf002752f6898bf24610c2282b999b2f0b880e0c09c4633438974e75b360a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953180000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
        "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
        "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
        "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
        "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
        "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
        "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
        "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
        "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
        "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
        "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08"
      ],
      "summary": {
        "checker_exit": 12,
        "checker_verdict": "INCOMPLETE",
        "entry_count": 16,
        "last_entry_type": "gate_decision",
        "log_head": "15:4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
        "log_relpath": "log.jsonl",
        "refusal_reason": "candidate introduces disallowed HOLD",
        "scenario": "wrong-commit-approval",
        "steps_relpath": null,
        "task_codes": [
          []
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": true
      },
      "steps": null
    },
    "self-review": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        },
        {
          "body": {
            "builder_vendor": "VENDOR_B",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "build_commit",
          "idempotency_key": "382a374b664c53f6826bc1ef4df06ed66433c8a117fa08f447ace9189bfdcb0b",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 5,
          "sig": "78120c31d156821065928a910118003a208c43621048a1e2af8d6ce4374b921d9b2efac09c1599cbc8ee14139b026fc2df27c9be954468921a8dec9c73f97109",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952200000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "RUNNER_SANDBOX",
            "review_commit_seq": null,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "84c0853960d903a1b46ecc861b371c4ea25c11318967adf03589f4b2f3d2f353",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 6,
          "sig": "9f632ad085759b599507a6f7c7ecdfb4f79c19205c9b26fb3bb7a57d8991b759b3a118e9ecccb5377dce7456e48a3991b923052a29772bc6a4df2e643dbb510c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952260000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "37ed512d6c289b8253563895d6cb7e883435f7a2bf7146fd17505dcb6ba33514",
            "commit": "3333333333333333333333333333333333333333",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 0,
            "new_error": 0,
            "new_pass": 9,
            "per_test_results_sha256": "213261fafa5ff5fada7caa47ae3989b7ca8a0767bd79ccb9eecb67780836f754",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": null,
            "target": "BUILD",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "tests_run",
          "idempotency_key": "43c8b4a066c7c944122868772df2b1a07577acf0ee8ac7dc5cccc8736572cf72",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 7,
          "sig": "0a99a4d1714e130c4b42c0d3a3d260f7acbf4eaa0e1ca2d12f8d2a2c56ee55a9b7fd67097b70d490642945c95f06bb0d1078eab6976ee4e4844fc845e7fb740c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952500000
        },
        {
          "body": {
            "ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "padded_bytes": 4096,
            "padded_plaintext_sha256": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9"
          },
          "entry_type": "submit_result",
          "idempotency_key": "ccb8cd4a5384f0e831408bce224cd138dabc41321a7ff2963884333013525e8d",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 8,
          "sig": "da3e63598c02712b6079827b091858c427e0278b9279d8b761f1180fac8b984ccad1550cc1addc1c9c075de4d208b628b6212ad893c7eb4ef730718a31d2a208",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952560000
        },
        {
          "body": {
            "client_mode": "PUSH",
            "expires_at_ms": 1795956200000,
            "heartbeat_ms": 900000,
            "holder_platform": "API_FRAMEWORK_Z",
            "holder_role": "REVIEWER-A",
            "lease_token_id": "LT-00000000000000d4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "c32fb57c7b5b175ac42f0e19ccab4b819bdb49e04e29d61b2bd5e4507edbdbf8",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 9,
          "sig": "b0584aac430e41ebb9a514f8dd4eb0575cdd1ccb9ec7b63d4525ff7fd62ec9e360fffdbbf26cf68b0ef022035040ab6776ac3f0f491ff4b66a20cc8c37a45d00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952600000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
        "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
        "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
        "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
        "533d58827c87cc52e58861879db59ee055bd5546af5bd7eda3e052503015cfc5"
      ],
      "summary": {
        "checker_exit": 12,
        "checker_verdict": "INCOMPLETE",
        "entry_count": 10,
        "last_entry_type": "lease_grant",
        "log_head": "9:533d58827c87cc52e58861879db59ee055bd5546af5bd7eda3e052503015cfc5",
        "log_relpath": "log.jsonl",
        "refusal_reason": "candidate introduces disallowed HOLD",
        "scenario": "self-review",
        "steps_relpath": null,
        "task_codes": [
          []
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": true
      },
      "steps": null
    },
    "stale-lease": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5"
      ],
      "summary": {
        "checker_exit": 12,
        "checker_verdict": "INCOMPLETE",
        "entry_count": 5,
        "last_entry_type": "lease_grant",
        "log_head": "4:4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "log_relpath": "log.jsonl",
        "refusal_reason": "candidate introduces disallowed HOLD",
        "scenario": "stale-lease",
        "steps_relpath": null,
        "task_codes": [
          []
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": true
      },
      "steps": null
    },
    "tripwire-advance": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        },
        {
          "body": {
            "builder_vendor": "VENDOR_B",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "build_commit",
          "idempotency_key": "382a374b664c53f6826bc1ef4df06ed66433c8a117fa08f447ace9189bfdcb0b",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 5,
          "sig": "78120c31d156821065928a910118003a208c43621048a1e2af8d6ce4374b921d9b2efac09c1599cbc8ee14139b026fc2df27c9be954468921a8dec9c73f97109",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952200000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "RUNNER_SANDBOX",
            "review_commit_seq": null,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "84c0853960d903a1b46ecc861b371c4ea25c11318967adf03589f4b2f3d2f353",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 6,
          "sig": "9f632ad085759b599507a6f7c7ecdfb4f79c19205c9b26fb3bb7a57d8991b759b3a118e9ecccb5377dce7456e48a3991b923052a29772bc6a4df2e643dbb510c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952260000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "37ed512d6c289b8253563895d6cb7e883435f7a2bf7146fd17505dcb6ba33514",
            "commit": "3333333333333333333333333333333333333333",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 0,
            "new_error": 0,
            "new_pass": 9,
            "per_test_results_sha256": "213261fafa5ff5fada7caa47ae3989b7ca8a0767bd79ccb9eecb67780836f754",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": null,
            "target": "BUILD",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "tests_run",
          "idempotency_key": "43c8b4a066c7c944122868772df2b1a07577acf0ee8ac7dc5cccc8736572cf72",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 7,
          "sig": "0a99a4d1714e130c4b42c0d3a3d260f7acbf4eaa0e1ca2d12f8d2a2c56ee55a9b7fd67097b70d490642945c95f06bb0d1078eab6976ee4e4844fc845e7fb740c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952500000
        },
        {
          "body": {
            "ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "padded_bytes": 4096,
            "padded_plaintext_sha256": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9"
          },
          "entry_type": "submit_result",
          "idempotency_key": "ccb8cd4a5384f0e831408bce224cd138dabc41321a7ff2963884333013525e8d",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 8,
          "sig": "da3e63598c02712b6079827b091858c427e0278b9279d8b761f1180fac8b984ccad1550cc1addc1c9c075de4d208b628b6212ad893c7eb4ef730718a31d2a208",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952560000
        },
        {
          "body": {
            "client_mode": "PUSH",
            "expires_at_ms": 1795956200000,
            "heartbeat_ms": 900000,
            "holder_platform": "API_FRAMEWORK_Z",
            "holder_role": "REVIEWER-C",
            "lease_token_id": "LT-00000000000000d4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "c32fb57c7b5b175ac42f0e19ccab4b819bdb49e04e29d61b2bd5e4507edbdbf8",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 9,
          "sig": "4a330926387e26ee0c44979b67ae19e8dca8e967f13c62ea42693da74e224d49285036d33db8c2c3fda7fded22ee85627a5a07e23b041a4cddd075b7c5c6700d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952600000
        },
        {
          "body": {
            "author_ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "findings_ciphertext_sha256": "696013a909c8b7764cc5451f9715007418004efdca1d5862387e148ea74807a2",
            "findings_padded_sha256": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "lease_token_id": "LT-00000000000000d4",
            "reviewer_vendor": "VENDOR_C",
            "submit_seq": 8
          },
          "entry_type": "review_commit",
          "idempotency_key": "f128763b181fb0a3097b5f6966dd749445bc334aff9c8e5caa304bfd67297f9c",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 10,
          "sig": "bf5636790da972b4cd9a573c346c30f6f283011f07fc9ca1d4a6cd64b121ff115344b93ba12ed0d1645f29e5a0ecf07f1ba969646d7837b73330c3a3852ea802",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953000000
        },
        {
          "body": {
            "author_padded_sha256_recomputed": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9",
            "findings_padded_sha256_recomputed": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "review_commit_seq": 10,
            "submit_seq": 8,
            "verdict": "PASS"
          },
          "entry_type": "reveal",
          "idempotency_key": "090e72577d9a34bd841f6b0f2a13cecfb8d5ec453cd62d3979af4419db15282f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 11,
          "sig": "1f79c45488dcb6c854d026f89adce714c8f6e44009f99d5312a248c7a360cc5f7aad5cbb252a33a33a7e6db51b4937d98506f6b746f6a01eb2632184231f2e0d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953060000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "REVIEWER",
            "review_commit_seq": 10,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "2da1180fa90f2bb88949395af613bfce0348ffa3e57fb366d5bfc754c14fac06",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 12,
          "sig": "f847f0fcc64a7f7a4e93c6bc1e8de3455b2d06f4a664f42e088700e179ee46344b06572dc517b3a15974dda602ad5e28bd435e42b66942a03feb8d3c8669030d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953070000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "reviewer_vendor": "VENDOR_C",
            "stub_checked": true,
            "tests_reveal_seq": 12,
            "verdict": "PASS"
          },
          "entry_type": "adequacy_review",
          "idempotency_key": "636995d7cc591b15e0c90ecd22841e4e73e01a7427545a91c8ed826c9b9c7e2a",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": null,
          "prev_hash": "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 13,
          "sig": "1a8e5ce32355cc067e29497e1d49adfc6a1a4675ded2e9b6b711be2461c982ed952850a1bd3d2e231d4b9320f7bbba49c2dfbf51cd0f10c8cfbf7755e113580a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953100000
        },
        {
          "body": {
            "base_commit": "1111111111111111111111111111111111111111",
            "baseline_commit": "1111111111111111111111111111111111111111",
            "commit": "3333333333333333333333333333333333333333",
            "counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "cumulative_counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "fingerprinter_version": "fp.v0.3",
            "prev_blast_seq": null,
            "rule_version": "blast.v0.3",
            "task_kind": "BUGFIX",
            "violations": []
          },
          "entry_type": "blast_radius",
          "idempotency_key": "e55993686ffaa8c6a209ac0888fb5571bc3d99a3e599ebe3ffc132a50a8a5267",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 14,
          "sig": "f670077b459d6c0e84f8ab7b50118c981945b4f6121767e23960874f284bc9a704e3034726f82fec7b1e1bcd6d9c427784575663a72ecfee78f90aaa4ee11d04",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953120000
        },
        {
          "body": {
            "commit": "3333333333333333333333333333333333333333",
            "decision": "ADVANCE",
            "input_seqs": [
              0,
              1,
              2,
              3,
              4,
              5,
              6,
              7,
              8,
              9,
              10,
              11,
              12,
              13,
              14
            ],
            "needs_approval": true,
            "reasons": [
              "ALL_CHECKS_TRUE"
            ],
            "rule_version": "gate.v0.4"
          },
          "entry_type": "gate_decision",
          "idempotency_key": "9fb934e7997c2067db6fa826480520a505de949c7dd745714c0f44bb536b3a19",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 15,
          "sig": "adf354279e5f0e2b93f0f46b1fa992ca14b298eb865039a43d93c077441474d1b90cf002752f6898bf24610c2282b999b2f0b880e0c09c4633438974e75b360a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953180000
        },
        {
          "body": {
            "fields": {
              "action": "MERGE",
              "adequacy_review_entry_sha256": "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
              "base_commit": "1111111111111111111111111111111111111111",
              "blast_radius_entry_sha256": "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
              "commit": "3333333333333333333333333333333333333333",
              "log_head_seq": 15,
              "log_head_sha256": "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
              "nonce": "dddddddddddddddddddddddddddddddd",
              "repo": "example-org/example-repo",
              "reveal_entry_sha256": "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
              "spend_cap_cents": 0,
              "target_ref": "refs/heads/main",
              "task_id": "TASK-EX4",
              "task_kind": "BUGFIX",
              "tests_run_entry_sha256": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
              "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
              "valid_until_ms": 1795956000000
            },
            "fields_digest": "551bce090f3927f322b6809d26b520028724c7b45fac6841bd7335f92a80058e",
            "webauthn": {
              "alg": -8,
              "authenticator_data": "XkUwuGZsUU-YkAZdBEvuDTuIVcZHezyUEp5h7xrsX5wFAAAAAQ",
              "client_data_json": "eyJ0eXBlIjoid2ViYXV0aG4uZ2V0IiwiY2hhbGxlbmdlIjoiVlJ2T0NRODVKX01pdG9DZEpyVWdBb2NreDdSZnJHaEJ2WE0xLVNxQUJZNCIsIm9yaWdpbiI6Imh0dHBzOi8vZGVzay5leGFtcGxlIn0",
              "credential_id": "EXAMPLE-CRED-w",
              "signature": "lcWoxPC_ZF67U-Z_0U3PfjHcgJBXCX1APeqG2w5km2X1wUcK2GWmMtddAoUJAPR6Zgr7I0a0yN09he_xNg2rAA"
            }
          },
          "entry_type": "approval",
          "idempotency_key": "7c88a42c6d0a657169e6698c654edf8f36798cda4eea5653d80e894ca424313d",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 16,
          "sig": "ad75ab2b791549622a345048063d2eea2175b702e2d8363854919a3fd1e94306cb57ab2885983da8aabf7f40cf26d850a5134a08557291b3aa419b006ec99404",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953600000
        },
        {
          "body": {
            "detail_code": "EXAMPLE_CANARY",
            "kind": "CANARY",
            "related_seq": null
          },
          "entry_type": "tripwire",
          "idempotency_key": "212112863f414c899b89fc2e7728e815378b4d8f516a32883337b76cf492fc78",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "e4758c87cc44902b49abb6f69385f8d583e2f198555d8d918a1e7e451645c493",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 17,
          "sig": "290b77e5f17150b0a136187b69824d89d2b745e8c629653417b9cf1ebd16298065ade77a6313d25d5e7b2374d95a094659fe9d9bed53b07b07e906b243f80907",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953610000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
        "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
        "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
        "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
        "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
        "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
        "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
        "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
        "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
        "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
        "4dafe8db1d0f3812205aa0f0f54c8326a1ce028892f4db69491da5dd69e50c08",
        "e4758c87cc44902b49abb6f69385f8d583e2f198555d8d918a1e7e451645c493",
        "dd05bd9ba62b203e64820d4413e2ae1dd851eb269ca99bb2f0ddb422bbc59d1b"
      ],
      "summary": {
        "checker_exit": 10,
        "checker_verdict": "HOLD",
        "entry_count": 18,
        "last_entry_type": "tripwire",
        "log_head": "17:dd05bd9ba62b203e64820d4413e2ae1dd851eb269ca99bb2f0ddb422bbc59d1b",
        "log_relpath": "log.jsonl",
        "refusal_reason": "candidate introduces disallowed HOLD",
        "scenario": "tripwire-advance",
        "steps_relpath": null,
        "task_codes": [
          [
            "TRIPWIRE_HOLD"
          ]
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": true
      },
      "steps": null
    },
    "gate-hold-advance": {
      "entries": [
        {
          "body": {
            "owner_credentials": [
              {
                "alg": -8,
                "credential_id": "EXAMPLE-CRED-w",
                "public_key": "Rr738O2EjLIWKXQ2rOQ7Ab1qXdNGCCE9NruVTYTMCzc"
              }
            ],
            "owner_origin": "https://desk.example",
            "owner_rp_id": "desk.example",
            "roles": [
              {
                "class": "BROKER",
                "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
                "role": "BROKER",
                "vendor": "HUB"
              },
              {
                "class": "GATE",
                "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
                "role": "GATE",
                "vendor": "HUB"
              },
              {
                "class": "RUNNER",
                "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
                "role": "RUNNER",
                "vendor": "HUB"
              },
              {
                "class": "MANAGER",
                "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
                "role": "MANAGER",
                "vendor": "VENDOR_M"
              },
              {
                "class": "TEST_AUTHOR",
                "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
                "role": "SPEC-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
                "role": "BUILDER-B",
                "vendor": "VENDOR_B"
              },
              {
                "class": "BUILDER",
                "key_id": "ed25519:1be81418f00c3f4d9a16bfcc79f98dc8ab46bcc2c26b774de929e274dd488c02",
                "role": "BUILDER-E",
                "vendor": "VENDOR_E"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
                "role": "REVIEWER-C",
                "vendor": "VENDOR_C"
              },
              {
                "class": "REVIEWER",
                "key_id": "ed25519:9b3a9b3b011ba3507900cc6667793242dd73233a3ab0336cda72fbb64f41f2e6",
                "role": "REVIEWER-A",
                "vendor": "VENDOR_A"
              },
              {
                "class": "ARBITER",
                "key_id": "ed25519:23d715e8f6261abc85cd9112556486464d171e82838289b5283569071b4cca82",
                "role": "ARBITER-D",
                "vendor": "VENDOR_D"
              }
            ],
            "rules_version": "roles.v0.4"
          },
          "entry_type": "trust_root",
          "idempotency_key": "70f6ea4dba4291c28ccca1d00dbad88da4644bd3347f3990d431c7d76bc7ebfa",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "0000000000000000000000000000000000000000000000000000000000000000",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 0,
          "sig": "1935bd638ce4ed4dd20e176752f6fc3b1196c97384bb2196968bcdd9e791010b340fcebb19df8dec72d322b2fe0bee1869a43769e423509dae1b9b4317a59003",
          "task_id": "TASK-EX4",
          "ts_ms": 1795949990000
        },
        {
          "body": {
            "author_role": "BUILDER-B",
            "base_commit": "1111111111111111111111111111111111111111",
            "repo": "example-org/example-repo",
            "reviewer_rule": {
              "differ_role": true,
              "differ_session": true,
              "differ_vendor": true
            },
            "spend_cap_cents": 0,
            "task_kind": "BUGFIX",
            "title_sha256": "6d2939ab606caab21f994cd1326bfb6791ec442655cb97380cb199156c18e3ce"
          },
          "entry_type": "task_open",
          "idempotency_key": "b64b28c1d38a35184f586f471a718a10a4ad6025c6f4169c505713685e1843d3",
          "key_id": "ed25519:1f2caa5439f47a931b6fc9d5515a20a9b72b26216a50a9df1844b4d98f77f6d7",
          "lease_id": null,
          "prev_hash": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
          "role": "MANAGER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 1,
          "sig": "124ff0c43bbbb2db7ae9f54ae0613c72fe0babb613effb442f2efff524375a4e46a715a5317e34f76dad091c8b9b3d88b222a7a629a003ad122d7b141520cb05",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950000000
        },
        {
          "body": {
            "author_role": "SPEC-A",
            "author_vendor": "VENDOR_A",
            "base_commit": "1111111111111111111111111111111111111111",
            "block_bytes": 4096,
            "flake_reruns": 3,
            "interface_sha256": "2f99ec8b613d2cd397453528ff21138c703d0469ea6b64033d52464cebea81ed",
            "max_build_runs": 2,
            "n_guard": 3,
            "n_new": 9,
            "n_tests": 12,
            "padded_blocks": 3,
            "stub_raise_or_assert_count": 0,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "suite_ciphertext_sha256": "21a9314f4608d76184c22bab38b93c85fcabda494ed0165091a6d11e444ddce0",
            "suite_padded_sha256": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "suite_wall_clock_reads": 0
          },
          "entry_type": "tests_sealed",
          "idempotency_key": "acf5ecac9224650726c06d596c06e4fcc4f219057e3508d90c61af7c634a16e1",
          "key_id": "ed25519:dff916bf4aad076a30901dc362cbac938143ea16a03e416218620cf939bb7071",
          "lease_id": null,
          "prev_hash": "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
          "role": "SPEC-A",
          "schema_version": "qorhub.log.v0.5",
          "seq": 2,
          "sig": "8f6e53f07e8e2eb20c5fd40ce9fe7ef347899a5697ce18682294ee58e4d4a5adfbd5486d95bed4c3c904bd1666fd09abf913eb44997132d33230c9b19be2d30c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950300000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "b2602af9c4d92d78ca55c815a3468057e05cd918f9e79bab19ca6c5aeb3a43be",
            "commit": "1111111111111111111111111111111111111111",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 9,
            "new_error": 0,
            "new_pass": 0,
            "per_test_results_sha256": "d62104446ddd3c33cd5e9dba44a7bf26a3fe242bd4a9068798b9a120c98e40d3",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": "654927acf1250e51a2a9f714bf1da66a9b02f3dad9128c9196cb5431f7fa2292",
            "target": "BASE_WITH_STUB",
            "tests_sealed_seq": 2,
            "tree": "2222222222222222222222222222222222222222"
          },
          "entry_type": "tests_run",
          "idempotency_key": "0d4e2672a3ec978dd1f259f67c3fe7b00092a92d9873d9187474cee00614bde5",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 3,
          "sig": "f451d23159bb436a551efce97d6f97f241dbb18fb252ff8f4195b786cc7e9136934a6784241c5d111ef14b479e391ea794276f62a0cdbf6bf93c3dd79b0d440f",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950400000
        },
        {
          "body": {
            "client_mode": "POLL",
            "expires_at_ms": 1795954060000,
            "heartbeat_ms": 900000,
            "holder_platform": "DESKTOP_APP_Y",
            "holder_role": "BUILDER-B",
            "lease_token_id": "LT-00000000000000b4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "b47018820220f282f899864a92eb9e6570ace279571e16736a6d716a31eee57f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 4,
          "sig": "d2d130c4f9975ce335e9a797714a2757e051f84fbb64687a1b4261cf436a0fc44f105db20254ec72305e92354a0d886b3fb415add700fefd5d1a5589db659f00",
          "task_id": "TASK-EX4",
          "ts_ms": 1795950460000
        },
        {
          "body": {
            "builder_vendor": "VENDOR_B",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "build_commit",
          "idempotency_key": "382a374b664c53f6826bc1ef4df06ed66433c8a117fa08f447ace9189bfdcb0b",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 5,
          "sig": "78120c31d156821065928a910118003a208c43621048a1e2af8d6ce4374b921d9b2efac09c1599cbc8ee14139b026fc2df27c9be954468921a8dec9c73f97109",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952200000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "RUNNER_SANDBOX",
            "review_commit_seq": null,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "84c0853960d903a1b46ecc861b371c4ea25c11318967adf03589f4b2f3d2f353",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 6,
          "sig": "9f632ad085759b599507a6f7c7ecdfb4f79c19205c9b26fb3bb7a57d8991b759b3a118e9ecccb5377dce7456e48a3991b923052a29772bc6a4df2e643dbb510c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952260000
        },
        {
          "body": {
            "clock": "VIRTUAL",
            "code_tokens_sha256": "37ed512d6c289b8253563895d6cb7e883435f7a2bf7146fd17505dcb6ba33514",
            "commit": "3333333333333333333333333333333333333333",
            "guard_error": 0,
            "guard_fail": 0,
            "guard_pass": 3,
            "lockfile_sha256": "9c996440f7ef2e78d70bd41e2693cc521cc9230d3b56b69b388c8fa057e5e097",
            "n_flaky": 0,
            "network": "NONE",
            "new_assert_fail": 0,
            "new_error": 0,
            "new_pass": 9,
            "per_test_results_sha256": "213261fafa5ff5fada7caa47ae3989b7ca8a0767bd79ccb9eecb67780836f754",
            "reruns": 3,
            "run_index": 1,
            "runner_image_digest": "sha256:a48091373010563df34463e1828ae480619f00b5019b071bd3c293751e76730d",
            "seed": 20261129,
            "stub_sha256": null,
            "target": "BUILD",
            "tests_sealed_seq": 2,
            "tree": "4444444444444444444444444444444444444444"
          },
          "entry_type": "tests_run",
          "idempotency_key": "43c8b4a066c7c944122868772df2b1a07577acf0ee8ac7dc5cccc8736572cf72",
          "key_id": "ed25519:45ab3c33504413b6c39418e124ba01bf180ad25dc0d76b25b0a5f7e5c79c9496",
          "lease_id": null,
          "prev_hash": "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
          "role": "RUNNER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 7,
          "sig": "0a99a4d1714e130c4b42c0d3a3d260f7acbf4eaa0e1ca2d12f8d2a2c56ee55a9b7fd67097b70d490642945c95f06bb0d1078eab6976ee4e4844fc845e7fb740c",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952500000
        },
        {
          "body": {
            "ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "commit": "3333333333333333333333333333333333333333",
            "lease_token_id": "LT-00000000000000b4",
            "padded_bytes": 4096,
            "padded_plaintext_sha256": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9"
          },
          "entry_type": "submit_result",
          "idempotency_key": "ccb8cd4a5384f0e831408bce224cd138dabc41321a7ff2963884333013525e8d",
          "key_id": "ed25519:7533a619cd867ac8aa79bd5432abf66f32ce14a42a739075bb5a9de36f772927",
          "lease_id": "L-00000000000000a4",
          "prev_hash": "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
          "role": "BUILDER-B",
          "schema_version": "qorhub.log.v0.5",
          "seq": 8,
          "sig": "da3e63598c02712b6079827b091858c427e0278b9279d8b761f1180fac8b984ccad1550cc1addc1c9c075de4d208b628b6212ad893c7eb4ef730718a31d2a208",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952560000
        },
        {
          "body": {
            "client_mode": "PUSH",
            "expires_at_ms": 1795956200000,
            "heartbeat_ms": 900000,
            "holder_platform": "API_FRAMEWORK_Z",
            "holder_role": "REVIEWER-C",
            "lease_token_id": "LT-00000000000000d4"
          },
          "entry_type": "lease_grant",
          "idempotency_key": "c32fb57c7b5b175ac42f0e19ccab4b819bdb49e04e29d61b2bd5e4507edbdbf8",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 9,
          "sig": "4a330926387e26ee0c44979b67ae19e8dca8e967f13c62ea42693da74e224d49285036d33db8c2c3fda7fded22ee85627a5a07e23b041a4cddd075b7c5c6700d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795952600000
        },
        {
          "body": {
            "author_ciphertext_sha256": "a4991cd7bcfd8d845900a3d64459cafb794070dd600e729cf84bc206078611a3",
            "findings_ciphertext_sha256": "696013a909c8b7764cc5451f9715007418004efdca1d5862387e148ea74807a2",
            "findings_padded_sha256": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "lease_token_id": "LT-00000000000000d4",
            "reviewer_vendor": "VENDOR_C",
            "submit_seq": 8
          },
          "entry_type": "review_commit",
          "idempotency_key": "f128763b181fb0a3097b5f6966dd749445bc334aff9c8e5caa304bfd67297f9c",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": "L-00000000000000c4",
          "prev_hash": "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 10,
          "sig": "bf5636790da972b4cd9a573c346c30f6f283011f07fc9ca1d4a6cd64b121ff115344b93ba12ed0d1645f29e5a0ecf07f1ba969646d7837b73330c3a3852ea802",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953000000
        },
        {
          "body": {
            "author_padded_sha256_recomputed": "3cbcb7677433c91d33ac084cca739b2b1929b40053b5e60bedc3358be14d96b9",
            "findings_padded_sha256_recomputed": "f3226430ffd344aeea2a3dcecd6b6ee0f998933b7c8baae7514db4783e295c7c",
            "review_commit_seq": 10,
            "submit_seq": 8,
            "verdict": "PASS"
          },
          "entry_type": "reveal",
          "idempotency_key": "090e72577d9a34bd841f6b0f2a13cecfb8d5ec453cd62d3979af4419db15282f",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 11,
          "sig": "1f79c45488dcb6c854d026f89adce714c8f6e44009f99d5312a248c7a360cc5f7aad5cbb252a33a33a7e6db51b4937d98506f6b746f6a01eb2632184231f2e0d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953060000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "revealed_to": "REVIEWER",
            "review_commit_seq": 10,
            "suite_padded_sha256_recomputed": "ca0da7a7ff3e88ab74192f0bb8b3666fe0776083c1c185ad6acc36c67f984aa6",
            "tests_sealed_seq": 2
          },
          "entry_type": "tests_reveal",
          "idempotency_key": "2da1180fa90f2bb88949395af613bfce0348ffa3e57fb366d5bfc754c14fac06",
          "key_id": "ed25519:31087bc469f5c6afa5d9d93bb5511a7c4357f4499828aa038a4b08416503c57a",
          "lease_id": null,
          "prev_hash": "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
          "role": "BROKER",
          "schema_version": "qorhub.log.v0.5",
          "seq": 12,
          "sig": "f847f0fcc64a7f7a4e93c6bc1e8de3455b2d06f4a664f42e088700e179ee46344b06572dc517b3a15974dda602ad5e28bd435e42b66942a03feb8d3c8669030d",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953070000
        },
        {
          "body": {
            "build_commit_seq": 5,
            "reviewer_vendor": "VENDOR_C",
            "stub_checked": true,
            "tests_reveal_seq": 12,
            "verdict": "PASS"
          },
          "entry_type": "adequacy_review",
          "idempotency_key": "636995d7cc591b15e0c90ecd22841e4e73e01a7427545a91c8ed826c9b9c7e2a",
          "key_id": "ed25519:0867e961735494ac94b29e8d8f626c72d17c745bc02d3b1ff430c67cd62abcd7",
          "lease_id": null,
          "prev_hash": "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
          "role": "REVIEWER-C",
          "schema_version": "qorhub.log.v0.5",
          "seq": 13,
          "sig": "1a8e5ce32355cc067e29497e1d49adfc6a1a4675ded2e9b6b711be2461c982ed952850a1bd3d2e231d4b9320f7bbba49c2dfbf51cd0f10c8cfbf7755e113580a",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953100000
        },
        {
          "body": {
            "base_commit": "1111111111111111111111111111111111111111",
            "baseline_commit": "1111111111111111111111111111111111111111",
            "commit": "3333333333333333333333333333333333333333",
            "counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "cumulative_counts": {
              "ci_config_touched": 0,
              "deps_added": 0,
              "deps_removed": 0,
              "dynamic_dispatch_added": 0,
              "exec_sinks_added": 0,
              "files_touched": 3,
              "files_unparsed": 0,
              "lines_added": 84,
              "lines_removed": 12,
              "network_sinks_added": 0,
              "protected_paths_hit": 0,
              "test_assertions_removed": 0,
              "test_files_touched": 0,
              "wall_clock_reads_added": 0
            },
            "fingerprinter_version": "fp.v0.3",
            "prev_blast_seq": null,
            "rule_version": "blast.v0.3",
            "task_kind": "BUGFIX",
            "violations": []
          },
          "entry_type": "blast_radius",
          "idempotency_key": "e55993686ffaa8c6a209ac0888fb5571bc3d99a3e599ebe3ffc132a50a8a5267",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 14,
          "sig": "f670077b459d6c0e84f8ab7b50118c981945b4f6121767e23960874f284bc9a704e3034726f82fec7b1e1bcd6d9c427784575663a72ecfee78f90aaa4ee11d04",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953120000
        },
        {
          "body": {
            "commit": "3333333333333333333333333333333333333333",
            "decision": "HOLD",
            "input_seqs": [
              0,
              1,
              2,
              3,
              4,
              5,
              6,
              7,
              8,
              9,
              10,
              11,
              12,
              13,
              14
            ],
            "needs_approval": false,
            "reasons": [
              "ALL_CHECKS_TRUE"
            ],
            "rule_version": "gate.v0.4"
          },
          "entry_type": "gate_decision",
          "idempotency_key": "9fb934e7997c2067db6fa826480520a505de949c7dd745714c0f44bb536b3a19",
          "key_id": "ed25519:33c1365e6b6600d16a57c25c0937c78a2f3ddf2a652bcfb5722bd84a63ce00e9",
          "lease_id": null,
          "prev_hash": "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
          "role": "GATE",
          "schema_version": "qorhub.log.v0.5",
          "seq": 15,
          "sig": "5d62620e0b51866b42dcd1a1d96857081780ba88f7809a42492a0e7d9af6a52bc998a4598d1ef12cc99122d26c380c69f4ebdeeb5a30840c734812d33310c901",
          "task_id": "TASK-EX4",
          "ts_ms": 1795953180000
        }
      ],
      "line_hashes": [
        "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "54961458caae00c088371d7fd758aa3580564eb5b8265678eb726d21b46d2d6c",
        "083e447bca3964f2eafdfde6e1029a3a24b223177df62118b44274555c1caab0",
        "edd26aa273f51dee5488a4065df5bb052939cb7e57e60332126e1f30c7e81cca",
        "4fd7f6a84c5ac3d6361329ba1d56ee41be6de2886fc975b90f0f0fbb92a122c5",
        "971ecdd24df16db1a8b333b77b6ad1bcea3238d764f5e454847ab60c8f1172d5",
        "bd719483ccb237f0cf424b5e8acc5e10a75041c1467adacc9545f3f997dae9d9",
        "b162e80c9deb9f7bfce51a0ba4bc2fb8ab2559441116463f8117a6ce46fa06fd",
        "4700138086554bcc374a8b28990803802157a50ee4983b232c16f58e3d86817f",
        "3dfe25b97f59c07bf6eb65d83c9be9b0f9d79852b6c657a3c60e1bebbd2ab006",
        "e45185b1fa2fae1c075a60dd1d52495e45ae4dea4485ac68b95fa13ac4f533c3",
        "30689a515b6a0761f0443f01eed7e09eebd557919fb92022e58db46765461649",
        "f7f9d3e3ed5c3e13e6af63bf3f961a95a7da3a0c5fb82721d9dec65aaf83f41e",
        "fa4bb760563e35d4ee17946e858859b2a3defaff9bcf3885b8f49f51a8ce0bf3",
        "f4cf49e3f495d486cdbbc92fb96ef8dfd3edbea860d4d4483dbf34e4b0a14737",
        "5fb2c94f4aaf4fff12565808f02aacb7010362bf10c1fa72f80e130ef6d2d5c7"
      ],
      "summary": {
        "checker_exit": 12,
        "checker_verdict": "INCOMPLETE",
        "entry_count": 16,
        "last_entry_type": "gate_decision",
        "log_head": "15:5fb2c94f4aaf4fff12565808f02aacb7010362bf10c1fa72f80e130ef6d2d5c7",
        "log_relpath": "log.jsonl",
        "refusal_reason": "candidate introduces disallowed HOLD",
        "scenario": "gate-hold-advance",
        "steps_relpath": null,
        "task_codes": [
          []
        ],
        "task_id": "TASK-EX4",
        "trust_root_sha256": "eb773a891b8ac10aaccb9ef52fd16adb464aead2e10de41e856e23f65c5f78bd",
        "writer_refused": true
      },
      "steps": null
    }
  }
};
