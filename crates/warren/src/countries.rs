//! Countries, by any of their names.
//!
//! ip-api.com, which says where an exit is, spells some of them in several ways,
//! such as Turkey and Türkiye, and people know yet others, or the code. So what
//! counts is which country a name means.

use std::collections::HashMap;
use std::sync::LazyLock;

/// A country that somebody asked for.
#[derive(Clone, Debug, PartialEq)]
pub struct Country {
    asked: String,
    /// Its code and its names, if it is one of [`ALL`].
    known: &'static str,
}

impl Country {
    /// By its code or name. Case, accents, spaces and signs don't matter.
    pub fn new(asked: &str) -> Country {
        static BY_NAME: LazyLock<HashMap<String, &str>> = LazyLock::new(|| {
            let names = |line: &'static str| line.split('|').map(move |it| (letters(it), line));
            ALL.lines().flat_map(names).collect()
        });
        Country {
            asked: asked.trim().to_string(),
            known: BY_NAME.get(&letters(asked)).copied().unwrap_or_default(),
        }
    }

    /// Is it this one? Of a country in [`ALL`], `name` is one of the names there, as
    /// this is asked for every exit.
    pub fn is(&self, name: &str) -> bool {
        let name = name.trim();
        let same = |other: &str| other.eq_ignore_ascii_case(name);
        !name.is_empty() && (same(&self.asked) || self.known.split('|').any(same))
    }
}

/// What tells names apart.
fn letters(name: &str) -> String {
    let name = name.trim().to_lowercase();
    let name = name.strip_prefix("the ").unwrap_or(&name);
    let plain = |letter| match letter {
        'å' | 'ã' | 'á' | 'à' => 'a',
        'ç' => 'c',
        'é' | 'è' => 'e',
        'í' => 'i',
        'ô' | 'ó' => 'o',
        'ü' => 'u',
        other => other,
    };
    name.chars()
        .map(plain)
        .filter(|c| c.is_alphanumeric())
        .collect()
}

/// Codes from ISO 3166-1, and names: those that ip-api.com uses, and others.
const ALL: &str = "\
AD|Andorra
AE|United Arab Emirates|UAE
AF|Afghanistan
AG|Antigua and Barbuda
AI|Anguilla
AL|Albania
AM|Armenia
AO|Angola
AQ|Antarctica
AR|Argentina
AS|American Samoa
AT|Austria
AU|Australia
AW|Aruba
AX|Åland Islands
AZ|Azerbaijan
BA|Bosnia and Herzegovina
BB|Barbados
BD|Bangladesh
BE|Belgium
BF|Burkina Faso
BG|Bulgaria
BH|Bahrain
BI|Burundi
BJ|Benin
BL|Saint Barthelemy|Saint Barthélemy
BM|Bermuda
BN|Brunei|Brunei Darussalam
BO|Bolivia
BQ|Bonaire, Sint Eustatius and Saba|Bonaire, Saint Eustatius and Saba
BR|Brazil
BS|Bahamas
BT|Bhutan
BV|Bouvet Island
BW|Botswana
BY|Belarus
BZ|Belize
CA|Canada
CC|Cocos Islands
CD|Democratic Republic of the Congo|DR Congo
CF|Central African Republic
CG|Republic of the Congo|Congo Republic|Congo
CH|Switzerland
CI|Ivory Coast|Côte d'Ivoire
CK|Cook Islands
CL|Chile
CM|Cameroon
CN|China
CO|Colombia
CR|Costa Rica
CU|Cuba
CV|Cabo Verde|Cape Verde
CW|Curacao|Curaçao
CX|Christmas Island
CY|Cyprus
CZ|Czechia|Czech Republic
DE|Germany
DJ|Djibouti
DK|Denmark
DM|Dominica
DO|Dominican Republic
DZ|Algeria
EC|Ecuador
EE|Estonia
EG|Egypt
EH|Western Sahara
ER|Eritrea
ES|Spain
ET|Ethiopia
FI|Finland
FJ|Fiji
FK|Falkland Islands
FM|Micronesia|Federated States of Micronesia
FO|Faroe Islands
FR|France
GA|Gabon
GB|United Kingdom|UK|Great Britain
GD|Grenada
GE|Georgia
GF|French Guiana
GG|Guernsey
GH|Ghana
GI|Gibraltar
GL|Greenland
GM|Gambia
GN|Guinea
GP|Guadeloupe
GQ|Equatorial Guinea
GR|Greece
GS|South Georgia and the South Sandwich Islands
GT|Guatemala
GU|Guam
GW|Guinea-Bissau
GY|Guyana
HK|Hong Kong
HM|Heard Island and McDonald Islands
HN|Honduras
HR|Croatia
HT|Haiti
HU|Hungary
ID|Indonesia
IE|Ireland
IL|Israel
IM|Isle of Man
IN|India
IO|British Indian Ocean Territory
IQ|Iraq
IR|Iran
IS|Iceland
IT|Italy
JE|Jersey
JM|Jamaica
JO|Jordan
JP|Japan
KE|Kenya
KG|Kyrgyzstan
KH|Cambodia
KI|Kiribati
KM|Comoros
KN|Saint Kitts and Nevis
KP|North Korea
KR|South Korea
KW|Kuwait
KY|Cayman Islands
KZ|Kazakhstan
LA|Laos
LB|Lebanon
LC|Saint Lucia
LI|Liechtenstein
LK|Sri Lanka
LR|Liberia
LS|Lesotho
LT|Lithuania
LU|Luxembourg
LV|Latvia
LY|Libya
MA|Morocco
MC|Monaco
MD|Moldova
ME|Montenegro
MF|Saint Martin
MG|Madagascar
MH|Marshall Islands
MK|North Macedonia|Macedonia
ML|Mali
MM|Myanmar|Burma
MN|Mongolia
MO|Macao|Macau
MP|Northern Mariana Islands
MQ|Martinique
MR|Mauritania
MS|Montserrat
MT|Malta
MU|Mauritius
MV|Maldives
MW|Malawi
MX|Mexico
MY|Malaysia
MZ|Mozambique
NA|Namibia
NC|New Caledonia
NE|Niger
NF|Norfolk Island
NG|Nigeria
NI|Nicaragua
NL|The Netherlands|Netherlands
NO|Norway
NP|Nepal
NR|Nauru
NU|Niue
NZ|New Zealand
OM|Oman
PA|Panama
PE|Peru
PF|French Polynesia
PG|Papua New Guinea
PH|Philippines
PK|Pakistan
PL|Poland
PM|Saint Pierre and Miquelon
PN|Pitcairn|Pitcairn Islands
PR|Puerto Rico
PS|Palestine|Palestinian Territory
PT|Portugal
PW|Palau
PY|Paraguay
QA|Qatar
RE|Reunion|Réunion
RO|Romania
RS|Serbia
RU|Russia
RW|Rwanda
SA|Saudi Arabia
SB|Solomon Islands
SC|Seychelles
SD|Sudan
SE|Sweden
SG|Singapore
SH|Saint Helena
SI|Slovenia
SJ|Svalbard and Jan Mayen
SK|Slovakia
SL|Sierra Leone
SM|San Marino
SN|Senegal
SO|Somalia
SR|Suriname
SS|South Sudan
ST|São Tomé and Príncipe|Sao Tome and Principe
SV|El Salvador
SX|Sint Maarten
SY|Syria
SZ|Eswatini|Swaziland
TC|Turks and Caicos Islands
TD|Chad
TF|French Southern Territories
TG|Togo
TH|Thailand
TJ|Tajikistan
TK|Tokelau
TL|Timor-Leste|Timor Leste|East Timor
TM|Turkmenistan
TN|Tunisia
TO|Tonga
TR|Türkiye|Turkey
TT|Trinidad and Tobago
TV|Tuvalu
TW|Taiwan
TZ|Tanzania
UA|Ukraine
UG|Uganda
UM|United States Minor Outlying Islands
US|United States|USA|United States of America
UY|Uruguay
UZ|Uzbekistan
VA|Vatican|Vatican City
VC|Saint Vincent and the Grenadines
VE|Venezuela
VG|British Virgin Islands
VI|U.S. Virgin Islands|US Virgin Islands
VN|Vietnam
VU|Vanuatu
WF|Wallis and Futuna
WS|Samoa
XK|Kosovo
YE|Yemen
YT|Mayotte
ZA|South Africa
ZM|Zambia
ZW|Zimbabwe";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_country_has_many_names() {
        for (asked, exit) in [
            ("US", "United States"),
            ("us", "United States"),
            ("usa", "United States"),
            ("united states", "United States"),
            ("United-States", "United States"),
            ("United States", "US"),
            ("UK", "United Kingdom"),
            ("gb", "United Kingdom"),
            ("nl", "The Netherlands"),
            ("Netherlands", "The Netherlands"),
            ("the netherlands", "Netherlands"),
            ("Turkey", "Türkiye"),
            ("TÜRKIYE", "Turkey"),
            ("Turkiye", "Türkiye"),
            ("ivory coast", "Côte d'Ivoire"),
            ("bq", "Bonaire, Saint Eustatius and Saba "),
            // Not in the list, but the same.
            ("atlantis", "Atlantis"),
        ] {
            assert!(Country::new(asked).is(exit), "{asked} is {exit}");
        }
        for (asked, exit) in [
            ("US", "Russia"),
            ("Niger", "Nigeria"),
            ("Guinea", "Guinea-Bissau"),
            ("Congo", "Democratic Republic of the Congo"),
            ("Samoa", "American Samoa"),
            ("United", "United States"),
            ("Atlantis", "Lemuria"),
            ("", ""),
            ("|", "United States"),
            ("United States|USA", "United States"),
        ] {
            assert!(!Country::new(asked).is(exit), "{asked} isn't {exit}");
        }
    }

    #[test]
    fn no_name_means_two_countries() {
        let mut seen = HashMap::new();
        for line in ALL.lines() {
            let code = line.split('|').next().unwrap();
            assert!(code.len() == 2 && code.bytes().all(|b| b.is_ascii_uppercase()));
            for name in line.split('|') {
                assert!(!letters(name).is_empty(), "{line}");
                assert!(letters(name).is_ascii(), "an accent is missing: {name}");
                let other = seen.insert(letters(name), code);
                assert!(
                    other.is_none_or(|it| it == code),
                    "{name}: {code}, {other:?}"
                );
            }
        }
        assert_eq!(ALL.lines().count(), 250);
    }
}
