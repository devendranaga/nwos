#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <getopt.h>
#include "netos_status.h"
#include "lms.h"

int main(int argc, char **argv)
{
    void *ctx;
    netos_status_t ret;
    uint8_t seed[] = {
        0x55, 0x8b, 0x89, 0x66, 0xc4, 0x8a, 0xe9, 0xcb,
        0x89, 0x8b, 0x42, 0x3c, 0x83, 0x44, 0x3a, 0xae,
        0x01, 0x4a, 0x72, 0xf1, 0xb1, 0xab, 0x5c, 0xc8,
        0x5c, 0xf1, 0xd8, 0x92, 0x90, 0x3b, 0x54, 0x39
    };
    uint8_t i[] = {
        0xd0, 0x8f, 0xab, 0xd4, 0xa2, 0x09, 0x1f, 0xf0,
        0xa8, 0xcb, 0x4e, 0xd8, 0x34, 0xe7, 0x45, 0x34
    };
    //
    // x[00] = d5db8497b5c628f4ac5548ccc4feefae7e91207fc6b2a20e4003e443afabca40
    // x[01] = 9b44280f4549b162211a9dd1ff50b1cad0dffc90f48d9ece289e9bbfb79e1e6a
    // x[02] = 3d778925489b7370dbc3f3a145603d26eda39e9f63066cb596eca2cd31d24bc4
    // x[03] = 9aba742ae668760f0b620d4eaf3f93062a687b6ee18eecb7ff7b9f116108e97e
    // x[04] = 2c47a491b6364b07eb2a632fdc3770543385fabf325c9b5828ba1a2a59abe158
    // x[05] = 8ca1ffdf118102eb0fc25840b862c9e4f57d8e6618d7fffbf495bf048c0c63ad
    // x[06] = ad4cdbae1656439e8a18936d9ea34365bc4cfa620afce6461fba274f2c95c9c3
    // x[07] = 9b26d1d914df888d1bc7304b1e1acbdfc081f241f2448dfe51e7b8d90d41eafb
    // x[08] = 66b6d06add66d185112992995a703d9f808ce754c183fcdd435db1dbb1dbdf09
    // x[09] = 484b0cfcfeb073fe3a0a08b377fc314059d08ec8d48ee983792970c412f8632a
    // x[10] = 1044f18270f74fa20f42f5464568d776c503254820061fc4b4fc0a452398ef6d
    // x[11] = 88ca58ba475af9b3b99826c5f5891550cc61cb8aed963f2bf88a682cef1470dc
    // x[12] = ddbfec699164394399c1be1d5adeae3263ea0c805ca7c111b7a879f32c6e28ef
    // x[13] = af91a3e2f87f6f31cebdfbe7c015a5af30912113db5a36e8f557832a95af7566
    // x[14] = 8845973ffa4f30e3a8c066f2ad8ee0202975e1f5d09d7db128c0f647712147cf
    // x[15] = 1bec26902fed5b922ca499ad0a65c5707e94c6010983f2c8e090cd4ccf21afdb
    // x[16] = e422793a6805384bfb36a381ced690314d10ba8d13c76a73b6804577a582d60f
    // x[17] = 75627758dbf1be635c876f81713d322ea127f6ffc8880f42ba51879cc0eb27b8
    // x[18] = 2e17b6965dbdecefa2012bffe24b2b36706770d073b23d45ebfa4df0d56720c9
    // x[19] = 155e2b831a089e2ac8d17097b3be6ba14ed7009d21cdc1b1d11227b5b52daf4a
    // x[20] = 1ca7f1805ba3ab67863eb9a023d3c51e1e7e825f96872d111184ded1ceae91a7
    // x[21] = 4b5893b837fb8d801848a0500e8b314646e1b10c00e5bb7254edeb125db8f0b2
    // x[22] = cd9f421783db090e087de46425d62d513597b00d7de32fad87752a79cee8b2a3
    // x[23] = 49c753e84c2517d3ad25d4b9ae818d08d7bc5bf72b497c400c3f8516a3f48c95
    // x[24] = 6f0354025dcf707d90603b70d21b245d3181f4063b1628c85d11eb1bc9732e8a
    // x[25] = 372cc3298d80573a2aeaa8eba3fa38b0794acf1a2ea92633d4cda5b155a6203d
    // x[26] = 69306b76f81c16771010669a23e27b63c960732621736abe2dbfb7a6a5d20fbe
    // x[27] = 1017a4c9d97e0a814cfadde25a8cb4413a8b1ce4e250c447b8a3c0af23de8136
    // x[28] = a376d6a83ec0860d8436288b8d71174c3b070f5a99eba88b78a9675ec37eb1d3
    // x[29] = 4e664341617b432e0e2d61eb6f443f75ab1e98c5d22b32016f0e17affca2da79
    // x[30] = 54b107b96cbfc6d9568772ee521aab724700d50a4b2a9ce47d00e82937175595
    // x[31] = 0476b0fa5c11fe0fb09b7ece563061254195ae1f422a37732460f2b7eaa4dbf7
    // x[32] = 656221ae86ea353ea91233cd0e47e4d2e611f38f521a9d61ffa7966feacc672c
    // x[33] = b34080f0df73be416c8c973de43966ce037634fe677284c6360bc24c1aa766e9
    // x[34] = c8b7a12f6c281e1ea806451ded60bb84011b9c3e5e4690eeea11d556f98b6a09
    // x[35] = a11e0c0760821a9544f82730fe700eb6bb29bb9fd09b9e6a71dd5f3e188431c2
    // x[36] = 8b381fd06a2f7edcba0df1c518eaafc6cdc65befaf26500339ab5bb03d6d4fc3
    // x[37] = 120b434bd39400e9861221bdc87300aeb2f7c0fe44f0e02caa016da531f5e4c9
    // x[38] = d2e3f0e7a9771db6e62da0d90bb221adb276b537571dba20c35c25bbed8df56d
    // x[39] = 5519b89bca0a4fca3dafa3f0e4c54dada9800edd7b5c7687001f9df222ce0589
    // x[40] = 4f21de9e53bdc2c1140a1c90ff6732d0b5c60081194d48f79cf7614cb469525a
    // x[41] = 56ead4c4c573d0b18a8f6b70dbdfe73192caf6af71c821fab032a8601cf51515
    // x[42] = 3db9255273bb9054a7f194748f28373ba123d73fc71fef43e7e2ac9a80008e85
    // x[43] = 153f20e7aeb07b33f0908f085c0a998c012b074daf839bc17574d674b20251ab
    // x[44] = c9f8e73fcc4f82a2df4e696cdfc3029e323d4fc3bce0e1f624d5a910ff0b2803
    // x[45] = 2abfac6cdaa92182ce003a78b99728930f46572f0f71363757914a1417df9125
    // x[46] = 0e97a1e7e3097585ffe4777a04cf7bc17f665392d17e7c08e4c51d4f5e9da982
    // x[47] = 6158c47ae4c33bbc59a6e1b8507fc6b90a1ea74a145c5cdef53e2c57e9cafe0d
    // x[48] = eb8052eb53441bf971f421185222d0f4d8a85b09605febeed4ecc9b0387a8432
    // x[49] = a508343d9637241139bfb20835be02ea543db72f18f33b26114a8d543985a873
    // x[50] = 94aede47896e5204bd011f2697f9791953c0f265909019a90804a3a59a4d5a48
    // x[51] = c0034a4bc30aa4c3f62147cac408b7b8d057bd7f44fb622bf71cafe120371478
    // x[52] = 75b29be01125f9bab4f26cc2aaa7db872fb69d1010ce07dadf145d04eea2d132
    // x[53] = af63fe10f0741fe4802410bd7a2c6d6549fec8cc868e938e18d5f548382531e6
    // x[54] = e2f075c0e51cab8a6d49c9a826683a322bb8c5d816c5b9b7aa5b87739133971e
    // x[55] = a40a7399a8637ea81559ec8a9dd1a9c5985d0af81436769807d7ac1725cdb7ba
    // x[56] = 5881521ee392cacdc553a0cc191bc6f46bebfdf32bff08bba5774a2534e5cdd9
    // x[57] = 4bca616344ee3a4528c6e3d1bd5b9b8e58e781377e348892a51a21ab9f4c4f42
    // x[58] = 0d04ff2b20cef1e42eb7d8684e6be650694e1d1bed1b78219c80a7b7d0f41fa6
    // x[59] = a0e3c01b92176491bb57aaf718b1dec0a64f2f87f98885c46e996ae9df92118e
    // x[60] = 10da0b9aa20cab80a23637ecee1532d267441ee54a82828d22fb7147bddec85b
    // x[61] = 1115917807ed9974ea067abe93c155785276d6fa57cdec4bdae2e9f21ec69738
    // x[62] = 6438e62862dbc863fe28238cd42943ef107878b7c8cf6ac761bca01cafa83454
    // x[63] = 797cf1fa58e62fc23d871a901c9a57fd39219581447b159a754a5445afb4d9c4
    // x[64] = ec9e848da179d2b9136d614cf1855b83b1d3945fbfdb1d2167cdcda593224e82
    // x[65] = ce603bbaf99de4eb95fed967e444fabd025d40a2d74afe0ad427c5e0d5ddfe32
    // x[66] = 86a05a2fc7ffaa70dbd3fa60e09d447cd76b2ff2b851c38e72650ade093ba8bd

    struct lms_pub_key pub_key;
    struct lms_priv_key priv_key;
    uint32_t q = 0;
    uint32_t lmots_type = 0;
    uint32_t lms_type = 0;
    int res;

    while ((res = getopt(argc, argv, "q:o:t:")) != -1) {
        switch (res) {
            case 'q':
                q = atoi(optarg);
            break;
            case 'o':
                lmots_type = atoi(optarg);
            break;
            case 't':
                lms_type = atoi(optarg);
            break;
        }
    }

    ctx = netos_lms_init_context();
    if (!ctx) {
        return -1;
    }

    priv_key.levels = 0;
    priv_key.lmots_type = lmots_type;
    priv_key.lms_type = lms_type;
    memcpy(priv_key.I, i, sizeof(i));
    priv_key.q = q;
    memcpy(priv_key.seed, seed, sizeof(seed));

    ret = lms_set_priv_key(ctx, &priv_key);
    if (ret == NETOS_STATUS_SUCCESS) {
        ret = lms_generate_pub_key(ctx, &priv_key, &pub_key);
    }

    char *msg = "The quick brown fox jumps over the lazy dog";
    struct lms_signature sig;

    ret = lms_generate_signature(ctx, &priv_key, (uint8_t *)msg, strlen(msg), &sig);
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    ret = lms_verify_signature(ctx, &pub_key, &sig, (uint8_t *)msg, strlen(msg));
    if (ret != NETOS_STATUS_SUCCESS) {
        return ret;
    }

    fprintf(stderr, "Lms signature verify ok\n");

    netos_lms_deinit_context(ctx);

    return 0;
}

