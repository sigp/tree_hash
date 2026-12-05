//! A union of two unions, of 1 and 81 options, every option a progressive container of 256 fields.
//!
//! Checking the pair compares 81 pairs of 256-field layouts in one constant.
//! That outruns the default constant evaluation budget, so the check allows the lint that enforces it.
#![allow(dead_code, reason = "only the shapes of these types are evaluated")]

use tree_hash::{Hash256, TreeHash};
use tree_hash_derive::TreeHash;

#[derive(TreeHash)]
#[tree_hash(struct_behaviour = "progressive_container", active_fields(1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1))]
struct Big {
    beacon_state_field_number_000: u64,
    beacon_state_field_number_001: Hash256,
    beacon_state_field_number_002: [u8; 48],
    beacon_state_field_number_003: u64,
    beacon_state_field_number_004: Hash256,
    beacon_state_field_number_005: [u8; 48],
    beacon_state_field_number_006: u64,
    beacon_state_field_number_007: Hash256,
    beacon_state_field_number_008: [u8; 48],
    beacon_state_field_number_009: u64,
    beacon_state_field_number_010: Hash256,
    beacon_state_field_number_011: [u8; 48],
    beacon_state_field_number_012: u64,
    beacon_state_field_number_013: Hash256,
    beacon_state_field_number_014: [u8; 48],
    beacon_state_field_number_015: u64,
    beacon_state_field_number_016: Hash256,
    beacon_state_field_number_017: [u8; 48],
    beacon_state_field_number_018: u64,
    beacon_state_field_number_019: Hash256,
    beacon_state_field_number_020: [u8; 48],
    beacon_state_field_number_021: u64,
    beacon_state_field_number_022: Hash256,
    beacon_state_field_number_023: [u8; 48],
    beacon_state_field_number_024: u64,
    beacon_state_field_number_025: Hash256,
    beacon_state_field_number_026: [u8; 48],
    beacon_state_field_number_027: u64,
    beacon_state_field_number_028: Hash256,
    beacon_state_field_number_029: [u8; 48],
    beacon_state_field_number_030: u64,
    beacon_state_field_number_031: Hash256,
    beacon_state_field_number_032: [u8; 48],
    beacon_state_field_number_033: u64,
    beacon_state_field_number_034: Hash256,
    beacon_state_field_number_035: [u8; 48],
    beacon_state_field_number_036: u64,
    beacon_state_field_number_037: Hash256,
    beacon_state_field_number_038: [u8; 48],
    beacon_state_field_number_039: u64,
    beacon_state_field_number_040: Hash256,
    beacon_state_field_number_041: [u8; 48],
    beacon_state_field_number_042: u64,
    beacon_state_field_number_043: Hash256,
    beacon_state_field_number_044: [u8; 48],
    beacon_state_field_number_045: u64,
    beacon_state_field_number_046: Hash256,
    beacon_state_field_number_047: [u8; 48],
    beacon_state_field_number_048: u64,
    beacon_state_field_number_049: Hash256,
    beacon_state_field_number_050: [u8; 48],
    beacon_state_field_number_051: u64,
    beacon_state_field_number_052: Hash256,
    beacon_state_field_number_053: [u8; 48],
    beacon_state_field_number_054: u64,
    beacon_state_field_number_055: Hash256,
    beacon_state_field_number_056: [u8; 48],
    beacon_state_field_number_057: u64,
    beacon_state_field_number_058: Hash256,
    beacon_state_field_number_059: [u8; 48],
    beacon_state_field_number_060: u64,
    beacon_state_field_number_061: Hash256,
    beacon_state_field_number_062: [u8; 48],
    beacon_state_field_number_063: u64,
    beacon_state_field_number_064: Hash256,
    beacon_state_field_number_065: [u8; 48],
    beacon_state_field_number_066: u64,
    beacon_state_field_number_067: Hash256,
    beacon_state_field_number_068: [u8; 48],
    beacon_state_field_number_069: u64,
    beacon_state_field_number_070: Hash256,
    beacon_state_field_number_071: [u8; 48],
    beacon_state_field_number_072: u64,
    beacon_state_field_number_073: Hash256,
    beacon_state_field_number_074: [u8; 48],
    beacon_state_field_number_075: u64,
    beacon_state_field_number_076: Hash256,
    beacon_state_field_number_077: [u8; 48],
    beacon_state_field_number_078: u64,
    beacon_state_field_number_079: Hash256,
    beacon_state_field_number_080: [u8; 48],
    beacon_state_field_number_081: u64,
    beacon_state_field_number_082: Hash256,
    beacon_state_field_number_083: [u8; 48],
    beacon_state_field_number_084: u64,
    beacon_state_field_number_085: Hash256,
    beacon_state_field_number_086: [u8; 48],
    beacon_state_field_number_087: u64,
    beacon_state_field_number_088: Hash256,
    beacon_state_field_number_089: [u8; 48],
    beacon_state_field_number_090: u64,
    beacon_state_field_number_091: Hash256,
    beacon_state_field_number_092: [u8; 48],
    beacon_state_field_number_093: u64,
    beacon_state_field_number_094: Hash256,
    beacon_state_field_number_095: [u8; 48],
    beacon_state_field_number_096: u64,
    beacon_state_field_number_097: Hash256,
    beacon_state_field_number_098: [u8; 48],
    beacon_state_field_number_099: u64,
    beacon_state_field_number_100: Hash256,
    beacon_state_field_number_101: [u8; 48],
    beacon_state_field_number_102: u64,
    beacon_state_field_number_103: Hash256,
    beacon_state_field_number_104: [u8; 48],
    beacon_state_field_number_105: u64,
    beacon_state_field_number_106: Hash256,
    beacon_state_field_number_107: [u8; 48],
    beacon_state_field_number_108: u64,
    beacon_state_field_number_109: Hash256,
    beacon_state_field_number_110: [u8; 48],
    beacon_state_field_number_111: u64,
    beacon_state_field_number_112: Hash256,
    beacon_state_field_number_113: [u8; 48],
    beacon_state_field_number_114: u64,
    beacon_state_field_number_115: Hash256,
    beacon_state_field_number_116: [u8; 48],
    beacon_state_field_number_117: u64,
    beacon_state_field_number_118: Hash256,
    beacon_state_field_number_119: [u8; 48],
    beacon_state_field_number_120: u64,
    beacon_state_field_number_121: Hash256,
    beacon_state_field_number_122: [u8; 48],
    beacon_state_field_number_123: u64,
    beacon_state_field_number_124: Hash256,
    beacon_state_field_number_125: [u8; 48],
    beacon_state_field_number_126: u64,
    beacon_state_field_number_127: Hash256,
    beacon_state_field_number_128: [u8; 48],
    beacon_state_field_number_129: u64,
    beacon_state_field_number_130: Hash256,
    beacon_state_field_number_131: [u8; 48],
    beacon_state_field_number_132: u64,
    beacon_state_field_number_133: Hash256,
    beacon_state_field_number_134: [u8; 48],
    beacon_state_field_number_135: u64,
    beacon_state_field_number_136: Hash256,
    beacon_state_field_number_137: [u8; 48],
    beacon_state_field_number_138: u64,
    beacon_state_field_number_139: Hash256,
    beacon_state_field_number_140: [u8; 48],
    beacon_state_field_number_141: u64,
    beacon_state_field_number_142: Hash256,
    beacon_state_field_number_143: [u8; 48],
    beacon_state_field_number_144: u64,
    beacon_state_field_number_145: Hash256,
    beacon_state_field_number_146: [u8; 48],
    beacon_state_field_number_147: u64,
    beacon_state_field_number_148: Hash256,
    beacon_state_field_number_149: [u8; 48],
    beacon_state_field_number_150: u64,
    beacon_state_field_number_151: Hash256,
    beacon_state_field_number_152: [u8; 48],
    beacon_state_field_number_153: u64,
    beacon_state_field_number_154: Hash256,
    beacon_state_field_number_155: [u8; 48],
    beacon_state_field_number_156: u64,
    beacon_state_field_number_157: Hash256,
    beacon_state_field_number_158: [u8; 48],
    beacon_state_field_number_159: u64,
    beacon_state_field_number_160: Hash256,
    beacon_state_field_number_161: [u8; 48],
    beacon_state_field_number_162: u64,
    beacon_state_field_number_163: Hash256,
    beacon_state_field_number_164: [u8; 48],
    beacon_state_field_number_165: u64,
    beacon_state_field_number_166: Hash256,
    beacon_state_field_number_167: [u8; 48],
    beacon_state_field_number_168: u64,
    beacon_state_field_number_169: Hash256,
    beacon_state_field_number_170: [u8; 48],
    beacon_state_field_number_171: u64,
    beacon_state_field_number_172: Hash256,
    beacon_state_field_number_173: [u8; 48],
    beacon_state_field_number_174: u64,
    beacon_state_field_number_175: Hash256,
    beacon_state_field_number_176: [u8; 48],
    beacon_state_field_number_177: u64,
    beacon_state_field_number_178: Hash256,
    beacon_state_field_number_179: [u8; 48],
    beacon_state_field_number_180: u64,
    beacon_state_field_number_181: Hash256,
    beacon_state_field_number_182: [u8; 48],
    beacon_state_field_number_183: u64,
    beacon_state_field_number_184: Hash256,
    beacon_state_field_number_185: [u8; 48],
    beacon_state_field_number_186: u64,
    beacon_state_field_number_187: Hash256,
    beacon_state_field_number_188: [u8; 48],
    beacon_state_field_number_189: u64,
    beacon_state_field_number_190: Hash256,
    beacon_state_field_number_191: [u8; 48],
    beacon_state_field_number_192: u64,
    beacon_state_field_number_193: Hash256,
    beacon_state_field_number_194: [u8; 48],
    beacon_state_field_number_195: u64,
    beacon_state_field_number_196: Hash256,
    beacon_state_field_number_197: [u8; 48],
    beacon_state_field_number_198: u64,
    beacon_state_field_number_199: Hash256,
    beacon_state_field_number_200: [u8; 48],
    beacon_state_field_number_201: u64,
    beacon_state_field_number_202: Hash256,
    beacon_state_field_number_203: [u8; 48],
    beacon_state_field_number_204: u64,
    beacon_state_field_number_205: Hash256,
    beacon_state_field_number_206: [u8; 48],
    beacon_state_field_number_207: u64,
    beacon_state_field_number_208: Hash256,
    beacon_state_field_number_209: [u8; 48],
    beacon_state_field_number_210: u64,
    beacon_state_field_number_211: Hash256,
    beacon_state_field_number_212: [u8; 48],
    beacon_state_field_number_213: u64,
    beacon_state_field_number_214: Hash256,
    beacon_state_field_number_215: [u8; 48],
    beacon_state_field_number_216: u64,
    beacon_state_field_number_217: Hash256,
    beacon_state_field_number_218: [u8; 48],
    beacon_state_field_number_219: u64,
    beacon_state_field_number_220: Hash256,
    beacon_state_field_number_221: [u8; 48],
    beacon_state_field_number_222: u64,
    beacon_state_field_number_223: Hash256,
    beacon_state_field_number_224: [u8; 48],
    beacon_state_field_number_225: u64,
    beacon_state_field_number_226: Hash256,
    beacon_state_field_number_227: [u8; 48],
    beacon_state_field_number_228: u64,
    beacon_state_field_number_229: Hash256,
    beacon_state_field_number_230: [u8; 48],
    beacon_state_field_number_231: u64,
    beacon_state_field_number_232: Hash256,
    beacon_state_field_number_233: [u8; 48],
    beacon_state_field_number_234: u64,
    beacon_state_field_number_235: Hash256,
    beacon_state_field_number_236: [u8; 48],
    beacon_state_field_number_237: u64,
    beacon_state_field_number_238: Hash256,
    beacon_state_field_number_239: [u8; 48],
    beacon_state_field_number_240: u64,
    beacon_state_field_number_241: Hash256,
    beacon_state_field_number_242: [u8; 48],
    beacon_state_field_number_243: u64,
    beacon_state_field_number_244: Hash256,
    beacon_state_field_number_245: [u8; 48],
    beacon_state_field_number_246: u64,
    beacon_state_field_number_247: Hash256,
    beacon_state_field_number_248: [u8; 48],
    beacon_state_field_number_249: u64,
    beacon_state_field_number_250: Hash256,
    beacon_state_field_number_251: [u8; 48],
    beacon_state_field_number_252: u64,
    beacon_state_field_number_253: Hash256,
    beacon_state_field_number_254: [u8; 48],
    beacon_state_field_number_255: u64,
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum One {
    #[tree_hash(selector = "1")]
    Option0(Big),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Many {
    #[tree_hash(selector = "1")]
    Option0(Big),
    #[tree_hash(selector = "2")]
    Option1(Big),
    #[tree_hash(selector = "3")]
    Option2(Big),
    #[tree_hash(selector = "4")]
    Option3(Big),
    #[tree_hash(selector = "5")]
    Option4(Big),
    #[tree_hash(selector = "6")]
    Option5(Big),
    #[tree_hash(selector = "7")]
    Option6(Big),
    #[tree_hash(selector = "8")]
    Option7(Big),
    #[tree_hash(selector = "9")]
    Option8(Big),
    #[tree_hash(selector = "10")]
    Option9(Big),
    #[tree_hash(selector = "11")]
    Option10(Big),
    #[tree_hash(selector = "12")]
    Option11(Big),
    #[tree_hash(selector = "13")]
    Option12(Big),
    #[tree_hash(selector = "14")]
    Option13(Big),
    #[tree_hash(selector = "15")]
    Option14(Big),
    #[tree_hash(selector = "16")]
    Option15(Big),
    #[tree_hash(selector = "17")]
    Option16(Big),
    #[tree_hash(selector = "18")]
    Option17(Big),
    #[tree_hash(selector = "19")]
    Option18(Big),
    #[tree_hash(selector = "20")]
    Option19(Big),
    #[tree_hash(selector = "21")]
    Option20(Big),
    #[tree_hash(selector = "22")]
    Option21(Big),
    #[tree_hash(selector = "23")]
    Option22(Big),
    #[tree_hash(selector = "24")]
    Option23(Big),
    #[tree_hash(selector = "25")]
    Option24(Big),
    #[tree_hash(selector = "26")]
    Option25(Big),
    #[tree_hash(selector = "27")]
    Option26(Big),
    #[tree_hash(selector = "28")]
    Option27(Big),
    #[tree_hash(selector = "29")]
    Option28(Big),
    #[tree_hash(selector = "30")]
    Option29(Big),
    #[tree_hash(selector = "31")]
    Option30(Big),
    #[tree_hash(selector = "32")]
    Option31(Big),
    #[tree_hash(selector = "33")]
    Option32(Big),
    #[tree_hash(selector = "34")]
    Option33(Big),
    #[tree_hash(selector = "35")]
    Option34(Big),
    #[tree_hash(selector = "36")]
    Option35(Big),
    #[tree_hash(selector = "37")]
    Option36(Big),
    #[tree_hash(selector = "38")]
    Option37(Big),
    #[tree_hash(selector = "39")]
    Option38(Big),
    #[tree_hash(selector = "40")]
    Option39(Big),
    #[tree_hash(selector = "41")]
    Option40(Big),
    #[tree_hash(selector = "42")]
    Option41(Big),
    #[tree_hash(selector = "43")]
    Option42(Big),
    #[tree_hash(selector = "44")]
    Option43(Big),
    #[tree_hash(selector = "45")]
    Option44(Big),
    #[tree_hash(selector = "46")]
    Option45(Big),
    #[tree_hash(selector = "47")]
    Option46(Big),
    #[tree_hash(selector = "48")]
    Option47(Big),
    #[tree_hash(selector = "49")]
    Option48(Big),
    #[tree_hash(selector = "50")]
    Option49(Big),
    #[tree_hash(selector = "51")]
    Option50(Big),
    #[tree_hash(selector = "52")]
    Option51(Big),
    #[tree_hash(selector = "53")]
    Option52(Big),
    #[tree_hash(selector = "54")]
    Option53(Big),
    #[tree_hash(selector = "55")]
    Option54(Big),
    #[tree_hash(selector = "56")]
    Option55(Big),
    #[tree_hash(selector = "57")]
    Option56(Big),
    #[tree_hash(selector = "58")]
    Option57(Big),
    #[tree_hash(selector = "59")]
    Option58(Big),
    #[tree_hash(selector = "60")]
    Option59(Big),
    #[tree_hash(selector = "61")]
    Option60(Big),
    #[tree_hash(selector = "62")]
    Option61(Big),
    #[tree_hash(selector = "63")]
    Option62(Big),
    #[tree_hash(selector = "64")]
    Option63(Big),
    #[tree_hash(selector = "65")]
    Option64(Big),
    #[tree_hash(selector = "66")]
    Option65(Big),
    #[tree_hash(selector = "67")]
    Option66(Big),
    #[tree_hash(selector = "68")]
    Option67(Big),
    #[tree_hash(selector = "69")]
    Option68(Big),
    #[tree_hash(selector = "70")]
    Option69(Big),
    #[tree_hash(selector = "71")]
    Option70(Big),
    #[tree_hash(selector = "72")]
    Option71(Big),
    #[tree_hash(selector = "73")]
    Option72(Big),
    #[tree_hash(selector = "74")]
    Option73(Big),
    #[tree_hash(selector = "75")]
    Option74(Big),
    #[tree_hash(selector = "76")]
    Option75(Big),
    #[tree_hash(selector = "77")]
    Option76(Big),
    #[tree_hash(selector = "78")]
    Option77(Big),
    #[tree_hash(selector = "79")]
    Option78(Big),
    #[tree_hash(selector = "80")]
    Option79(Big),
    #[tree_hash(selector = "81")]
    Option80(Big),
}

#[derive(TreeHash)]
#[tree_hash(enum_behaviour = "compatible_union")]
enum Outer {
    #[tree_hash(selector = "1")]
    Option0(One),
    #[tree_hash(selector = "2")]
    Option1(Many),
}

fn main() {
    let _ = <Outer as TreeHash>::MERKLE_SHAPE;
}
