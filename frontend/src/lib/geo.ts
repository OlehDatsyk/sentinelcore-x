/** ISO 3166-1 alpha-2 to the numeric id and name used by the world-atlas dataset. */
const COUNTRIES: Record<string, [string, string]> = {
  AE: ["784", "United Arab Emirates"], AR: ["032", "Argentina"], AT: ["040", "Austria"], AU: ["036", "Australia"], BD: ["050", "Bangladesh"], BE: ["056", "Belgium"], BG: ["100", "Bulgaria"],
  BR: ["076", "Brazil"], BY: ["112", "Belarus"], CA: ["124", "Canada"], CH: ["756", "Switzerland"], CL: ["152", "Chile"], CN: ["156", "China"], CO: ["170", "Colombia"], CZ: ["203", "Czechia"],
  DE: ["276", "Germany"], DK: ["208", "Denmark"], EG: ["818", "Egypt"], ES: ["724", "Spain"], FI: ["246", "Finland"], FR: ["250", "France"], GB: ["826", "United Kingdom"], GR: ["300", "Greece"],
  HK: ["344", "Hong Kong"], HU: ["348", "Hungary"], ID: ["360", "Indonesia"], IE: ["372", "Ireland"], IL: ["376", "Israel"], IN: ["356", "India"], IR: ["364", "Iran"], IT: ["380", "Italy"],
  JP: ["392", "Japan"], KE: ["404", "Kenya"], KP: ["408", "North Korea"], KR: ["410", "South Korea"], KZ: ["398", "Kazakhstan"], LT: ["440", "Lithuania"], LV: ["428", "Latvia"], MX: ["484", "Mexico"],
  MY: ["458", "Malaysia"], NG: ["566", "Nigeria"], NL: ["528", "Netherlands"], NO: ["578", "Norway"], NZ: ["554", "New Zealand"], PH: ["608", "Philippines"], PK: ["586", "Pakistan"], PL: ["616", "Poland"],
  PT: ["620", "Portugal"], RO: ["642", "Romania"], RS: ["688", "Serbia"], RU: ["643", "Russia"], SA: ["682", "Saudi Arabia"], SE: ["752", "Sweden"], SG: ["702", "Singapore"], TH: ["764", "Thailand"],
  TR: ["792", "Turkey"], TW: ["158", "Taiwan"], UA: ["804", "Ukraine"], US: ["840", "United States"], VN: ["704", "Vietnam"], ZA: ["710", "South Africa"],
};

export const countryName = (code: string) => COUNTRIES[code]?.[1] ?? code;
export const countryNumericId = (code: string) => COUNTRIES[code]?.[0];
