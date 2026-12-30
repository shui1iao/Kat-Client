/** Region recognition shared by group icons and the orbit backdrop. */
const REGIONS: { iso: string; name: string; match: RegExp; at: [lat: number, lon: number] }[] = [
  { iso: 'HK', name: '香港', match: /香港|(?:\b|_)hk(?:\b|_)|hong\s*kong/i, at: [22.3, 114.2] },
  { iso: 'TW', name: '台湾', match: /台湾|台灣|(?:\b|_)tw(?:\b|_)|taiwan/i, at: [24.5, 121.2] },
  { iso: 'JP', name: '日本', match: /日本|(?:\b|_)jp(?:\b|_)|japan|tokyo|osaka/i, at: [35.7, 139.7] },
  { iso: 'SG', name: '新加坡', match: /新加坡|狮城|(?:\b|_)sg(?:\b|_)|singapore/i, at: [1.35, 103.8] },
  { iso: 'US', name: '美国', match: /美国|美國|(?:\b|_)us(?:\b|_)|united\s*states|america/i, at: [34.05, -118.2] },
  { iso: 'KR', name: '韩国', match: /韩国|韓國|(?:\b|_)kr(?:\b|_)|korea/i, at: [37.5, 127] },
  { iso: 'GB', name: '英国', match: /英国|英國|(?:\b|_)(?:uk|gb)(?:\b|_)|britain|london/i, at: [51.5, -0.1] },
  { iso: 'DE', name: '德国', match: /德国|德國|(?:\b|_)de(?:\b|_)|germany/i, at: [50.1, 8.7] },
  { iso: 'FR', name: '法国', match: /法国|法國|(?:\b|_)fr(?:\b|_)|france/i, at: [48.9, 2.4] },
  { iso: 'CA', name: '加拿大', match: /加拿大|(?:\b|_)ca(?:\b|_)|canada/i, at: [49.3, -123.1] },
  { iso: 'AU', name: '澳洲', match: /澳大利亚|澳洲|(?:\b|_)au(?:\b|_)|australia/i, at: [-33.9, 151.2] },
  { iso: 'RU', name: '俄罗斯', match: /俄罗斯|俄国|(?:\b|_)ru(?:\b|_)|russia/i, at: [55.8, 37.6] },
  { iso: 'ID', name: '印尼', match: /印尼|印度尼西亚|印度尼西亞|indonesia|jakarta/i, at: [-6.2, 106.8] },
  { iso: 'IN', name: '印度', match: /印度(?!尼)|(?:\b|_)in(?:\b|_)|india/i, at: [19.1, 72.9] },
  { iso: 'TR', name: '土耳其', match: /土耳其|(?:\b|_)tr(?:\b|_)|turkey/i, at: [41, 29] },
  { iso: 'AR', name: '阿根廷', match: /阿根廷|(?:\b|_)ar(?:\b|_)|argentina/i, at: [-34.6, -58.4] },
  { iso: 'NL', name: '荷兰', match: /荷兰|(?:\b|_)nl(?:\b|_)|netherlands/i, at: [52.4, 4.9] },
];

export function isoToFlag(iso: string): string {
  return String.fromCodePoint(...[...iso].map((c) => 127397 + c.charCodeAt(0)));
}

export const regionName = (iso: string) => REGIONS.find((r) => r.iso === iso)?.name;

/** A flag in the name wins over words, so "🇯🇵 HK relay" is Japan. */
export function regionOf(name: string) {
  return REGIONS.find((r) => name.includes(isoToFlag(r.iso))) ?? REGIONS.find((r) => r.match.test(name));
}

/** The name without its flag, for rows that already show the flag as their icon. */
export function bareName(label: string): string {
  return label.replace(/[\u{1F1E6}-\u{1F1FF}]{2}\s*/gu, '').trim() || label;
}

/** Do not repeat a separately displayed flag. A differing node flag is still meaningful. */
export function nodeBesideFlag(name: string, iso?: string) {
  if (!iso || !/^[A-Z]{2}$/.test(iso)) return name;
  const flag = isoToFlag(iso);
  if (!name.includes(flag)) return name;
  return name.replace(flag, '').replace(/^[\s|·_–—-]+/, '').trim() || name;
}
