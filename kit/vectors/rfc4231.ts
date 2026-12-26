// HMAC-SHA-256 test vectors from RFC 4231 section 4, test cases 1 to 7,
// copied verbatim (one string per line of the RFC). Only the SHA-256 rows.
// https://www.rfc-editor.org/rfc/rfc4231#section-4

export interface HmacSha256Vector {
	/** The test case number in RFC 4231. */
	readonly case: number;
	/** The RFC section that holds the case. */
	readonly section: string;
	/** Hex. */
	readonly key: string;
	/** Hex. */
	readonly data: string;
	/** Hex. Test case 5 gives only the first 128 bits of the output (section 4.6). */
	readonly hmacSha256: string;
	/** The RFC truncated hmacSha256 to its first 128 bits. */
	readonly truncated: boolean;
}

export const hmacSha256Vectors: readonly HmacSha256Vector[] = [
	{
		case: 1,
		section: "4.2",
		key: "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b" + "0b0b0b0b",
		data: "4869205468657265",
		hmacSha256: "b0344c61d8db38535ca8afceaf0bf12b" + "881dc200c9833da726e9376c2e32cff7",
		truncated: false,
	},
	{
		case: 2,
		section: "4.3",
		key: "4a656665",
		data: "7768617420646f2079612077616e7420" + "666f72206e6f7468696e673f",
		hmacSha256: "5bdcc146bf60754e6a042426089575c7" + "5a003f089d2739839dec58b964ec3843",
		truncated: false,
	},
	{
		case: 3,
		section: "4.4",
		key: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" + "aaaaaaaa",
		data: "dddddddddddddddddddddddddddddddd" + "dddddddddddddddddddddddddddddddd" + "dddddddddddddddddddddddddddddddd" + "dddd",
		hmacSha256: "773ea91e36800e46854db8ebd09181a7" + "2959098b3ef8c122d9635514ced565fe",
		truncated: false,
	},
	{
		case: 4,
		section: "4.5",
		key: "0102030405060708090a0b0c0d0e0f10" + "111213141516171819",
		data: "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" + "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" + "cdcdcdcdcdcdcdcdcdcdcdcdcdcdcdcd" + "cdcd",
		hmacSha256: "82558a389a443c0ea4cc819899f2083a" + "85f0faa3e578f8077a2e3ff46729665b",
		truncated: false,
	},
	{
		case: 5,
		section: "4.6",
		key: "0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c0c" + "0c0c0c0c",
		data: "546573742057697468205472756e6361" + "74696f6e",
		hmacSha256: "a3b6167473100ee06e0c796c2955552b",
		truncated: true,
	},
	{
		case: 6,
		section: "4.7",
		key:
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaa",
		data: "54657374205573696e67204c61726765" + "72205468616e20426c6f636b2d53697a" + "65204b6579202d2048617368204b6579" + "204669727374",
		hmacSha256: "60e431591ee0b67f0d8a26aacbf5b77f" + "8e0bc6213728c5140546040f0ee37f54",
		truncated: false,
	},
	{
		case: 7,
		section: "4.8",
		key:
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" +
			"aaaaaa",
		data:
			"54686973206973206120746573742075" +
			"73696e672061206c6172676572207468" +
			"616e20626c6f636b2d73697a65206b65" +
			"7920616e642061206c61726765722074" +
			"68616e20626c6f636b2d73697a652064" +
			"6174612e20546865206b6579206e6565" +
			"647320746f2062652068617368656420" +
			"6265666f7265206265696e6720757365" +
			"642062792074686520484d414320616c" +
			"676f726974686d2e",
		hmacSha256: "9b09ffa71b942fcb27635fbcd5b0e944" + "bfdc63644f0713938a7f51535c3a35e2",
		truncated: false,
	},
];
