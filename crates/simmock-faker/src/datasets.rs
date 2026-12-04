//! Embedded 12-locale datasets and culturally accurate formatting rules.

use rand::seq::SliceRandom;
use rand::Rng;

/// Default character length used by [`text`] when `max_length` is omitted or non-positive.
pub const DEFAULT_TEXT_LENGTH: usize = 100;

/// Minimum clamped character length for [`text`].
pub const MIN_TEXT_LENGTH: usize = 5;

/// Maximum clamped character length for [`text`].
pub const MAX_TEXT_LENGTH: usize = 2000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NameOrder {
    FamilyFirstNoSpace,
    GivenFirstSpace,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LocaleStyle {
    ZhCn,
    ZhTw,
    EnNeutral,
    EnUs,
    EnGb,
    JaJp,
    KoKr,
    DeDe,
    FrFr,
    EsEs,
    PtBr,
    RuRu,
}

/// Static wordlist and formatting rules for one embedded locale.
#[derive(Debug, Clone, Copy)]
pub struct LocaleDataset {
    /// Canonical locale code matching `EMBEDDED_LOCALES`.
    pub code: &'static str,
    name_order: NameOrder,
    style: LocaleStyle,
    sentence_joiner: &'static str,
    first_names: &'static [&'static str],
    last_names: &'static [&'static str],
    email_locals: &'static [&'static str],
    email_domains: &'static [&'static str],
    cities: &'static [&'static str],
    provinces: &'static [&'static str],
    streets: &'static [&'static str],
    companies: &'static [&'static str],
    sentences: &'static [&'static str],
}

fn pick<'a, R: Rng + ?Sized>(slice: &'a [&'a str], rng: &mut R) -> &'a str {
    slice.choose(rng).copied().unwrap_or("")
}

impl LocaleDataset {
    /// Generates a localized given/first name.
    pub fn first_name<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        pick(self.first_names, rng).to_owned()
    }

    /// Generates a localized family/last name.
    pub fn last_name<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        pick(self.last_names, rng).to_owned()
    }

    /// Generates a culturally ordered full name.
    pub fn name<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        let first = pick(self.first_names, rng);
        let last = pick(self.last_names, rng);
        match self.name_order {
            NameOrder::FamilyFirstNoSpace => format!("{last}{first}"),
            NameOrder::GivenFirstSpace => format!("{first} {last}"),
        }
    }

    /// Generates a localized telephone number.
    pub fn phone<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        match self.style {
            LocaleStyle::ZhCn => format!(
                "+86 1{}{}-{:04}-{:04}",
                rng.gen_range(3_u8..=9),
                rng.gen_range(0_u8..=9),
                rng.gen_range(0_u16..=9999),
                rng.gen_range(0_u16..=9999)
            ),
            LocaleStyle::ZhTw => format!(
                "09{:02}-{:03}-{:03}",
                rng.gen_range(10_u8..=99),
                rng.gen_range(0_u16..=999),
                rng.gen_range(0_u16..=999)
            ),
            LocaleStyle::EnNeutral | LocaleStyle::EnUs => format!(
                "({:03}) {:03}-{:04}",
                rng.gen_range(201_u16..=989),
                rng.gen_range(200_u16..=999),
                rng.gen_range(0_u16..=9999)
            ),
            LocaleStyle::EnGb => format!(
                "+44 7{:03} {:06}",
                rng.gen_range(100_u16..=999),
                rng.gen_range(100_000_u32..=999_999)
            ),
            LocaleStyle::JaJp => {
                let prefix = ["090", "080", "070"].choose(rng).copied().unwrap_or("090");
                format!(
                    "{prefix}-{:04}-{:04}",
                    rng.gen_range(1000_u16..=9999),
                    rng.gen_range(1000_u16..=9999)
                )
            }
            LocaleStyle::KoKr => format!(
                "010-{:04}-{:04}",
                rng.gen_range(1000_u16..=9999),
                rng.gen_range(1000_u16..=9999)
            ),
            LocaleStyle::DeDe => {
                let prefix = ["151", "160", "170", "171", "176"]
                    .choose(rng)
                    .copied()
                    .unwrap_or("171");
                format!(
                    "+49 {prefix} {:07}",
                    rng.gen_range(1_000_000_u32..=9_999_999)
                )
            }
            LocaleStyle::FrFr => format!(
                "+33 6 {:02} {:02} {:02} {:02}",
                rng.gen_range(10_u8..=99),
                rng.gen_range(10_u8..=99),
                rng.gen_range(10_u8..=99),
                rng.gen_range(10_u8..=99)
            ),
            LocaleStyle::EsEs => format!(
                "+34 6{:02} {:03} {:03}",
                rng.gen_range(10_u8..=99),
                rng.gen_range(100_u16..=999),
                rng.gen_range(100_u16..=999)
            ),
            LocaleStyle::PtBr => {
                let ddd = ["11", "21", "31", "41", "51"]
                    .choose(rng)
                    .copied()
                    .unwrap_or("11");
                format!(
                    "+55 {ddd} 9{:04}-{:04}",
                    rng.gen_range(1000_u16..=9999),
                    rng.gen_range(1000_u16..=9999)
                )
            }
            LocaleStyle::RuRu => format!(
                "+7 (9{:02}) {:03}-{:02}-{:02}",
                rng.gen_range(10_u8..=99),
                rng.gen_range(100_u16..=999),
                rng.gen_range(10_u8..=99),
                rng.gen_range(10_u8..=99)
            ),
        }
    }

    /// Generates an ASCII-safe lowercase RFC-style email address.
    pub fn email<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        let local = pick(self.email_locals, rng);
        let domain = pick(self.email_domains, rng);
        let suffix = rng.gen_range(10_u16..=999);
        format!("{local}{suffix}@{domain}")
    }

    /// Generates a localized street address including postal code.
    pub fn address<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        let province = pick(self.provinces, rng);
        let city = pick(self.cities, rng);
        let street = pick(self.streets, rng);
        let num = rng.gen_range(1_u16..=998);
        match self.style {
            LocaleStyle::ZhCn => {
                let postal = rng.gen_range(100_000_u32..=999_999);
                format!("{province}{city}{street}{num}号 ({postal:06})")
            }
            LocaleStyle::ZhTw => {
                let postal = rng.gen_range(100_u16..=999);
                format!("{province}{city}{street}{num}號 ({postal:03})")
            }
            LocaleStyle::EnNeutral | LocaleStyle::EnUs => {
                let zip = rng.gen_range(10001_u32..=99950);
                format!("{num} {street}, {city}, {province} {zip:05}")
            }
            LocaleStyle::EnGb => {
                let area = ["SW1A", "EC2N", "M1", "EH1", "B1"]
                    .choose(rng)
                    .copied()
                    .unwrap_or("SW1A");
                let sector = rng.gen_range(1_u8..=9);
                let unit_a = char::from(rng.gen_range(b'A'..=b'Z'));
                let unit_b = char::from(rng.gen_range(b'A'..=b'Z'));
                format!("{num} {street}, {city}, {province} {area} {sector}{unit_a}{unit_b}")
            }
            LocaleStyle::JaJp => {
                let p1 = rng.gen_range(100_u16..=999);
                let p2 = rng.gen_range(1000_u16..=9999);
                let chome = rng.gen_range(1_u8..=6);
                let banchi = rng.gen_range(1_u8..=25);
                format!("〒{p1:03}-{p2:04} {province}{city}{street}{chome}-{banchi}")
            }
            LocaleStyle::KoKr => {
                let postal = rng.gen_range(10000_u32..=63999);
                format!("{province} {city} {street} {num} ({postal:05})")
            }
            LocaleStyle::DeDe => {
                let plz = rng.gen_range(10115_u32..=99998);
                format!("{street} {num}, {plz:05} {city}, {province}")
            }
            LocaleStyle::FrFr => {
                let cp = rng.gen_range(1000_u32..=95999);
                format!("{num} {street}, {cp:05} {city}, {province}")
            }
            LocaleStyle::EsEs => {
                let cp = rng.gen_range(1001_u32..=52080);
                format!("{street}, {num}, {cp:05} {city}, {province}")
            }
            LocaleStyle::PtBr => {
                let cep1 = rng.gen_range(10000_u32..=99999);
                let cep2 = rng.gen_range(100_u16..=999);
                format!("{street}, {num} - {city}, {province}, {cep1:05}-{cep2:03}")
            }
            LocaleStyle::RuRu => {
                let idx = rng.gen_range(101000_u32..=699999);
                format!("{idx:06}, {province}, г. {city}, {street}, д. {num}")
            }
        }
    }

    /// Generates a localized city name.
    pub fn city<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        pick(self.cities, rng).to_owned()
    }

    /// Generates a localized province, state, or prefecture name.
    pub fn province<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        pick(self.provinces, rng).to_owned()
    }

    /// Generates a localized company or organization name.
    pub fn company<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        pick(self.companies, rng).to_owned()
    }

    /// Generates a localized synthetic sentence.
    pub fn sentence<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        pick(self.sentences, rng).to_owned()
    }

    /// Generates a localized synthetic paragraph composed of 3 to 5 sentences.
    pub fn paragraph<R: Rng + ?Sized>(&self, rng: &mut R) -> String {
        let count = rng.gen_range(3_usize..=5);
        let mut out = String::new();
        for idx in 0..count {
            if idx > 0 {
                out.push_str(self.sentence_joiner);
            }
            out.push_str(pick(self.sentences, rng));
        }
        out
    }

    /// Generates localized text clamped to `[5, 2000]` characters (default `100`).
    pub fn text<R: Rng + ?Sized>(&self, rng: &mut R, max_length: Option<i64>) -> String {
        text(self, rng, max_length)
    }
}

/// Generates localized text clamped to `[5, 2000]` characters (default `100` when omitted or `<= 0`).
pub fn text<R: Rng + ?Sized>(
    dataset: &LocaleDataset,
    rng: &mut R,
    max_length: Option<i64>,
) -> String {
    let target = match max_length {
        Some(n) if n > 0 => {
            let clamped = n.clamp(
                i64::try_from(MIN_TEXT_LENGTH).unwrap_or(5),
                i64::try_from(MAX_TEXT_LENGTH).unwrap_or(2000),
            );
            usize::try_from(clamped).unwrap_or(MAX_TEXT_LENGTH)
        }
        _ => DEFAULT_TEXT_LENGTH,
    };

    let mut buf = String::new();
    let mut char_count = 0_usize;
    while char_count < target {
        if !buf.is_empty() && !dataset.sentence_joiner.is_empty() {
            buf.push_str(dataset.sentence_joiner);
            char_count += dataset.sentence_joiner.chars().count();
        }
        let s = pick(dataset.sentences, rng);
        buf.push_str(s);
        char_count += s.chars().count();
    }

    let mut truncated: String = buf.chars().take(target).collect();
    if truncated.ends_with(char::is_whitespace) {
        truncated.pop();
        truncated.push('.');
    }
    truncated
}

/// Resolves a canonical locale code to its dedicated [`LocaleDataset`].
#[must_use]
pub fn dataset_for_locale(code: &str) -> Option<&'static LocaleDataset> {
    match code {
        "zh_CN" => Some(&ZH_CN_DATASET),
        "zh_TW" => Some(&ZH_TW_DATASET),
        "en" => Some(&EN_DATASET),
        "en_US" => Some(&EN_US_DATASET),
        "en_GB" => Some(&EN_GB_DATASET),
        "ja_JP" => Some(&JA_JP_DATASET),
        "ko_KR" => Some(&KO_KR_DATASET),
        "de_DE" => Some(&DE_DE_DATASET),
        "fr_FR" => Some(&FR_FR_DATASET),
        "es_ES" => Some(&ES_ES_DATASET),
        "pt_BR" => Some(&PT_BR_DATASET),
        "ru_RU" => Some(&RU_RU_DATASET),
        _ => None,
    }
}

/// Resolves a locale code to its dataset, falling back to neutral `"en"`.
#[must_use]
pub fn dataset_or_fallback(code: &str) -> &'static LocaleDataset {
    dataset_for_locale(code).unwrap_or(&EN_DATASET)
}

static ZH_CN_DATASET: LocaleDataset = LocaleDataset {
    code: "zh_CN",
    name_order: NameOrder::FamilyFirstNoSpace,
    style: LocaleStyle::ZhCn,
    sentence_joiner: "",
    first_names: &[
        "伟", "芳", "敏", "静", "磊", "洋", "勇", "艳", "杰", "娟", "涛", "明", "超", "秀英",
        "桂英", "晨曦", "浩然", "子轩", "思琪", "宇航",
    ],
    last_names: &[
        "王", "李", "张", "刘", "陈", "杨", "黄", "赵", "周", "吴", "徐", "孙", "马", "朱",
        "胡", "郭", "林", "何", "高", "罗",
    ],
    email_locals: &[
        "wei.zhang", "fang.li", "min.wang", "lei.liu", "chen.yang", "jie.huang", "tao.zhao",
        "ming.zhou", "chao.wu", "haoran.xu", "zixuan.sun", "siqi.ma",
    ],
    email_domains: &[
        "example.cn",
        "simmock.dev",
        "mail.example.com",
        "demo.example.cn",
    ],
    cities: &[
        "北京市", "上海市", "广州市", "深圳市", "杭州市", "成都市", "南京市", "武汉市",
        "西安市", "苏州市", "重庆市", "青岛市",
    ],
    provinces: &[
        "北京市", "上海市", "广东省", "浙江省", "江苏省", "四川省", "湖北省", "陕西省",
        "山东省", "福建省", "湖南省", "安徽省",
    ],
    streets: &[
        "建国路", "人民大道", "解放大道", "中山路", "科技园路", "滨海大道", "复兴路",
        "长安街", "文三路", "深南大道", "天府大道", "延安路",
    ],
    companies: &[
        "星辰科技有限公司",
        "华云智能数据有限公司",
        "极光网络技术股份公司",
        "远景软件研发中心",
        "启航云计算有限公司",
        "领航数字科技有限公司",
        "智汇信息系统有限公司",
        "蓝海金融科技有限公司",
    ],
    sentences: &[
        "接口契约测试能够在上线前拦截绝大多数协议回归问题。",
        "稳定的本地化合成数据让自动化测试与压力测试更贴近真实业务。",
        "通过确定性随机种子，研发团队可以精确复现每一次边界校验。",
        "多协议网关同时支持动态模板渲染与上游透传转发。",
        "高并发场景下的延迟分布比单一平均耗时更能反映系统瓶颈。",
        "纯文本工作区结构便于团队直接通过版本库协同评审接口契约。",
    ],
};

static ZH_TW_DATASET: LocaleDataset = LocaleDataset {
    code: "zh_TW",
    name_order: NameOrder::FamilyFirstNoSpace,
    style: LocaleStyle::ZhTw,
    sentence_joiner: "",
    first_names: &[
        "冠宇", "怡君", "雅婷", "宗翰", "家豪", "欣怡", "志明", "淑芬", "承翰", "宜臻",
        "柏翰", "思穎", "宇軒", "佳穎", "建宏", "詩涵",
    ],
    last_names: &[
        "陳", "林", "黃", "張", "李", "王", "吳", "劉", "蔡", "楊", "許", "鄭", "謝", "郭",
        "洪", "邱",
    ],
    email_locals: &[
        "guanyu.chen", "yijun.lin", "yating.huang", "zonghan.chang", "jiahao.lee", "xinyi.wang",
        "chenghan.wu", "yizhen.tsai", "bohan.yang", "shihan.cheng",
    ],
    email_domains: &[
        "example.tw",
        "simmock.dev",
        "mail.example.tw",
        "demo.example.org",
    ],
    cities: &[
        "台北市", "新北市", "桃園市", "台中市", "台南市", "高雄市", "新竹市", "基隆市",
        "嘉義市", "彰化市",
    ],
    provinces: &[
        "台灣省", "台北市", "新北市", "桃園市", "台中市", "台南市", "高雄市", "新竹縣",
    ],
    streets: &[
        "忠孝東路", "信義路", "仁愛路", "敦化南路", "中山北路", "光復南路", "民權東路",
        "博愛路", "中正路", "復興北路",
    ],
    companies: &[
        "台智雲端股份有限公司",
        "海灣數位科技有限公司",
        "晨星資訊系統股份有限公司",
        "宏遠網路科技股份有限公司",
        "新創軟體研發股份有限公司",
        "極致數據股份有限公司",
    ],
    sentences: &[
        "清晰的介面契約有助於前後端團隊平行開發與整合測試。",
        "可重現的合成資料讓每次回歸測試都能維持一致的結果。",
        "自動化壓測報告能協助團隊提早發現服務瓶頸與逾時風險。",
        "本地環境與雲端環境雙向同步可避免設定分歧。",
        "穩健的錯誤診斷訊息能大幅縮短開發者的除錯時間。",
    ],
};

static EN_DATASET: LocaleDataset = LocaleDataset {
    code: "en",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::EnNeutral,
    sentence_joiner: " ",
    first_names: &[
        "Alex", "Jordan", "Taylor", "Morgan", "Casey", "Riley", "Cameron", "Avery", "Quinn",
        "Harper", "Rowan", "Elliot", "Parker", "Logan", "Jamie", "Skyler",
    ],
    last_names: &[
        "Smith", "Johnson", "Williams", "Brown", "Jones", "Miller", "Davis", "Wilson", "Moore",
        "Taylor", "Anderson", "Thomas", "Jackson", "White", "Harris", "Martin",
    ],
    email_locals: &[
        "alex.smith", "jordan.miller", "taylor.davis", "morgan.wilson", "casey.moore",
        "riley.anderson", "cameron.thomas", "avery.white", "quinn.harris", "harper.martin",
    ],
    email_domains: &["example.com", "example.org", "example.net", "simmock.test"],
    cities: &[
        "Springfield", "Riverton", "Oakridge", "Fairview", "Lakeside", "Brookfield",
        "Greenville", "Kingston", "Newport", "Georgetown",
    ],
    provinces: &[
        "Northern Region", "Central District", "Western Province", "Eastern Shire",
        "Coastal Territory", "Highland County", "Metro Area", "Valley State",
    ],
    streets: &[
        "Oak Street", "Maple Avenue", "Cedar Lane", "Park Boulevard", "River Road",
        "Highland Drive", "Market Street", "Station Road", "Elm Way", "Harbor View",
    ],
    companies: &[
        "Northstar Systems",
        "Apex Telemetry Labs",
        "Cloudbridge Software",
        "Horizon Data Works",
        "Vertex Core Technologies",
        "Beacon Integration Group",
        "Clearwater Platforms",
        "Summit Engineering Ltd",
    ],
    sentences: &[
        "Contract-driven mock endpoints prevent breaking API surprises before release.",
        "Deterministic synthetic data makes load testing and regression debugging reproducible.",
        "Clear bilingual diagnostics guide authors directly to valid template syntax.",
        "Multi-protocol test runners validate HTTP, GraphQL, WebSocket, and gRPC flows together.",
        "Plain-text project files keep API specifications transparent in code review.",
    ],
};

static EN_US_DATASET: LocaleDataset = LocaleDataset {
    code: "en_US",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::EnUs,
    sentence_joiner: " ",
    first_names: &[
        "Liam", "Olivia", "Noah", "Emma", "Ethan", "Sophia", "Mason", "Ava", "Lucas",
        "Isabella", "Benjamin", "Mia", "Henry", "Charlotte", "Daniel", "Amelia",
    ],
    last_names: &[
        "Carter", "Mitchell", "Perez", "Roberts", "Turner", "Phillips", "Campbell", "Parker",
        "Evans", "Edwards", "Collins", "Stewart", "Morris", "Rogers", "Reed", "Cook",
    ],
    email_locals: &[
        "liam.carter", "olivia.mitchell", "noah.roberts", "emma.turner", "ethan.phillips",
        "sophia.campbell", "mason.parker", "ava.evans", "lucas.collins", "henry.stewart",
    ],
    email_domains: &["example.com", "example.org", "simmock.dev", "mail.example.com"],
    cities: &[
        "Austin", "Seattle", "Denver", "Boston", "Chicago", "Portland", "Atlanta", "San Diego",
        "Minneapolis", "Raleigh",
    ],
    provinces: &[
        "California", "Texas", "Washington", "Colorado", "Massachusetts", "Illinois", "Oregon",
        "Georgia", "New York", "North Carolina",
    ],
    streets: &[
        "Congress Avenue", "Pine Street", "Broadway", "Boylston Street", "Michigan Avenue",
        "Hawthorne Boulevard", "Peachtree Street", "Market Street", "Main Street", "Capitol Way",
    ],
    companies: &[
        "Pacific Ridge Software Inc.",
        "Lone Star Cloud Corp.",
        "Cascade Analytics LLC",
        "Beacon Hill Systems",
        "Midwest Digital Group",
        "Redwood Platforms Inc.",
        "Liberty FinTech Labs",
        "Summit Works America",
    ],
    sentences: &[
        "Automated contract assertions catch schema drift in continuous integration.",
        "Realistic synthetic payloads keep staging environments free of sensitive customer records.",
        "Seeded generators produce identical fixture sequences across developer laptops and CI runners.",
        "Isolated worker processes protect desktop responsiveness during high-throughput benchmarks.",
        "Latency percentiles expose tail regressions long before average response times shift.",
    ],
};

static EN_GB_DATASET: LocaleDataset = LocaleDataset {
    code: "en_GB",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::EnGb,
    sentence_joiner: " ",
    first_names: &[
        "Oliver", "Amelia", "George", "Isla", "Arthur", "Freya", "Harry", "Poppy", "Leo",
        "Florence", "Charlie", "Willow", "Oscar", "Evie", "Jack", "Grace",
    ],
    last_names: &[
        "Davies", "Evans", "Thomas", "Roberts", "Walker", "Wright", "Thompson", "Robinson",
        "Hughes", "Edwards", "Green", "Hall", "Wood", "Clarke", "Patel", "Bennett",
    ],
    email_locals: &[
        "oliver.davies", "amelia.evans", "george.walker", "isla.wright", "arthur.hughes",
        "freya.clarke", "harry.robinson", "poppy.bennett", "charlie.patel", "grace.wood",
    ],
    email_domains: &["example.co.uk", "example.org.uk", "simmock.dev", "mail.example.co.uk"],
    cities: &[
        "London", "Manchester", "Edinburgh", "Birmingham", "Bristol", "Leeds", "Glasgow",
        "Oxford", "Cambridge", "Cardiff",
    ],
    provinces: &[
        "Greater London", "Greater Manchester", "Scotland", "West Midlands", "Somerset",
        "West Yorkshire", "Oxfordshire", "Cambridgeshire", "Wales", "Surrey",
    ],
    streets: &[
        "Fleet Street", "Oxford Road", "Princes Street", "Victoria Square", "King's Parade",
        "Regent Street", "Baker Street", "High Street", "Queen's Road", "Bishopsgate",
    ],
    companies: &[
        "Thames Valley Tech Ltd",
        "Albion Data Services Ltd",
        "Caledonia Cloud Ltd",
        "Pennine Systems PLC",
        "Severn Bridge Digital",
        "Camden Software Works",
        "Greenwich Telemetry Ltd",
        "Cotswold Platforms Ltd",
    ],
    sentences: &[
        "Carefully structured API stubs allow client teams to ship ahead of backend cutover.",
        "Regional telephone and postcode formats improve realism in cross-border test suites.",
        "Deterministic execution helps engineers isolate race conditions in distributed workflows.",
        "Self-contained test fixtures avoid fragile runtime calls to external data services.",
        "Clear schema diagnostics highlight mismatches immediately during pull request checks.",
    ],
};

static JA_JP_DATASET: LocaleDataset = LocaleDataset {
    code: "ja_JP",
    name_order: NameOrder::FamilyFirstNoSpace,
    style: LocaleStyle::JaJp,
    sentence_joiner: "",
    first_names: &[
        "陽翔", "結衣", "蓮", "葵", "湊", "陽菜", "樹", "莉子", "悠真", "凛", "大翔", "芽依",
        "朝陽", "さくら", "健太", "美咲",
    ],
    last_names: &[
        "佐藤", "鈴木", "高橋", "田中", "伊藤", "渡辺", "山本", "中村", "小林", "加藤",
        "吉田", "山田", "佐々木", "山口", "松本", "井上",
    ],
    email_locals: &[
        "haruto.sato", "yui.suzuki", "ren.takahashi", "aoi.tanaka", "minato.ito",
        "hina.watanabe", "itsuki.yamamoto", "riko.nakamura", "yuma.kobayashi", "misaki.kato",
    ],
    email_domains: &["example.jp", "simmock.dev", "mail.example.jp", "demo.example.jp"],
    cities: &[
        "渋谷区", "新宿区", "港区", "大阪市北区", "名古屋市中区", "福岡市博多区", "札幌市中央区",
        "京都市中京区", "横浜市西区", "仙台市青葉区",
    ],
    provinces: &[
        "東京都", "大阪府", "愛知県", "福岡県", "北海道", "京都府", "神奈川県", "宮城県",
        "兵庫県", "広島県",
    ],
    streets: &[
        "道玄坂", "西新宿", "六本木", "梅田", "栄", "博多駅前", "大通西", "烏丸通", "みなとみらい",
        "一番町",
    ],
    companies: &[
        "東京クラウド株式会社",
        "桜ソフト開発株式会社",
        "富士データシステム株式会社",
        "青空ネットワーク株式会社",
        "未来テック株式会社",
        "北斗エンジニアリング株式会社",
    ],
    sentences: &[
        "明確な仕様定義はフロントエンドとバックエンドの並行開発を加速します。",
        "再現可能なテストデータにより境界条件の検証が容易になります。",
        "複数プロトコルに対応したモックサーバーが結合試験の効率を高めます。",
        "高負荷時のレイテンシ分布を計測することでボトルネックを早期に特定できます。",
        "テキストベースの設定管理はチームでの差分レビューに最適です。",
    ],
};

static KO_KR_DATASET: LocaleDataset = LocaleDataset {
    code: "ko_KR",
    name_order: NameOrder::FamilyFirstNoSpace,
    style: LocaleStyle::KoKr,
    sentence_joiner: " ",
    first_names: &[
        "민준", "서연", "도윤", "서윤", "예준", "지우", "시우", "하은", "주원", "민서",
        "지호", "수빈", "준서", "지민", "현우", "유진",
    ],
    last_names: &[
        "김", "이", "박", "최", "정", "강", "조", "윤", "장", "임", "한", "오", "서", "신",
        "권", "황",
    ],
    email_locals: &[
        "minjun.kim", "seoyeon.lee", "doyun.park", "seoyun.choi", "yejun.jung", "jiwoo.kang",
        "siwoo.cho", "haeun.yoon", "juwon.jang", "minseo.han",
    ],
    email_domains: &["example.kr", "simmock.dev", "mail.example.kr", "demo.example.com"],
    cities: &[
        "강남구", "서초구", "송파구", "분당구", "해운대구", "수성구", "유성구", "연수구",
        "영통구", "종로구",
    ],
    provinces: &[
        "서울특별시", "부산광역시", "대구광역시", "인천광역시", "대전광역시", "경기도",
        "강원특별자치도", "제주특별자치도",
    ],
    streets: &[
        "테헤란로", "강남대로", "세종대로", "판교역로", "센텀중앙로", "동대구로", "대학로",
        "송도과학로", "광교중앙로", "을지로",
    ],
    companies: &[
        "한빛클라우드 주식회사",
        "새롬데이터시스템",
        "미래소프트웨어 주식회사",
        "청계테크놀로지",
        "누리네트워크랩",
        "다온플랫폼 주식회사",
    ],
    sentences: &[
        "계약 기반 모의 서버는 배포 전에 API 회귀 오류를 효과적으로 차단합니다.",
        "고정 시드를 사용하면 동일한 합성 데이터 시퀀스를 정확히 재현할 수 있습니다.",
        "다양한 로캘 형식을 지원하는 테스트 데이터는 글로벌 서비스 검증에 필수적입니다.",
        "부하 테스트에서 백분위 지연 시간은 시스템 안정성을 평가하는 핵심 지표입니다.",
        "텍스트 중심 프로젝트 구조는 코드 리뷰와 버전 관리를 단순하게 만듭니다.",
    ],
};

static DE_DE_DATASET: LocaleDataset = LocaleDataset {
    code: "de_DE",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::DeDe,
    sentence_joiner: " ",
    first_names: &[
        "Lukas", "Hannah", "Leon", "Mia", "Finn", "Emma", "Jonas", "Sofia", "Felix", "Lina",
        "Paul", "Clara", "Maximilian", "Marie", "Julian", "Lea",
    ],
    last_names: &[
        "Müller", "Schmidt", "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker",
        "Schulz", "Hoffmann", "Schäfer", "Koch", "Bauer", "Richter", "Klein", "Wolf",
    ],
    email_locals: &[
        "lukas.mueller", "hannah.schmidt", "leon.schneider", "mia.fischer", "finn.weber",
        "emma.meyer", "jonas.wagner", "sofia.becker", "felix.schulz", "clara.richter",
    ],
    email_domains: &["example.de", "simmock.dev", "mail.example.de", "demo.example.eu"],
    cities: &[
        "Berlin", "München", "Hamburg", "Frankfurt am Main", "Köln", "Stuttgart", "Düsseldorf",
        "Leipzig", "Dresden", "Hannover",
    ],
    provinces: &[
        "Berlin", "Bayern", "Hamburg", "Hessen", "Nordrhein-Westfalen", "Baden-Württemberg",
        "Sachsen", "Niedersachsen",
    ],
    streets: &[
        "Friedrichstraße", "Maximilianstraße", "Mönckebergstraße", "Zeil", "Königsallee",
        "Königstraße", "Kurfürstendamm", "Bahnhofstraße", "Schillerstraße", "Hauptstraße",
    ],
    companies: &[
        "RheinCloud GmbH",
        "Nordlicht Systeme AG",
        "Alpenwerk Software GmbH",
        "Elbe Datenplattform GmbH",
        "MainTech Solutions GmbH",
        "Spree Digitalwerk GmbH",
    ],
    sentences: &[
        "Klare Schnittstellenverträge verhindern unerwartete Integrationsfehler vor der Auslieferung.",
        "Deterministische Testdaten ermöglichen reproduzierbare Analysen bei Lasttests.",
        "Zweisprachige Fehlermeldungen verkürzen die Diagnosezeit im Entwickleralltag erheblich.",
        "Isolierte Worker-Prozesse sichern die Reaktionsfähigkeit der Desktop-Anwendung.",
        "Textbasierte Projektdateien lassen sich sauber über Git verwalten und prüfen.",
    ],
};

static FR_FR_DATASET: LocaleDataset = LocaleDataset {
    code: "fr_FR",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::FrFr,
    sentence_joiner: " ",
    first_names: &[
        "Gabriel", "Emma", "Léo", "Jade", "Raphaël", "Louise", "Arthur", "Alice", "Louis",
        "Chloé", "Lucas", "Léa", "Jules", "Manon", "Hugo", "Camille",
    ],
    last_names: &[
        "Martin", "Bernard", "Thomas", "Petit", "Robert", "Richard", "Durand", "Dubois",
        "Moreau", "Laurent", "Simon", "Michel", "Lefebvre", "Leroy", "Roux", "David",
    ],
    email_locals: &[
        "gabriel.martin", "emma.bernard", "leo.thomas", "jade.petit", "raphael.robert",
        "louise.richard", "arthur.durand", "alice.dubois", "chloe.moreau", "camille.laurent",
    ],
    email_domains: &["example.fr", "simmock.dev", "mail.example.fr", "demo.example.eu"],
    cities: &[
        "Paris", "Lyon", "Marseille", "Toulouse", "Nice", "Nantes", "Bordeaux", "Lille",
        "Strasbourg", "Rennes",
    ],
    provinces: &[
        "Île-de-France", "Auvergne-Rhône-Alpes", "Provence-Alpes-Côte d'Azur", "Occitanie",
        "Pays de la Loire", "Nouvelle-Aquitaine", "Hauts-de-France", "Grand Est", "Bretagne",
    ],
    streets: &[
        "Rue de Rivoli", "Avenue des Champs-Élysées", "Rue de la République", "Boulevard Haussmann",
        "Rue Victor Hugo", "Avenue Jean Jaurès", "Cours Mirabeau", "Rue Nationale",
    ],
    companies: &[
        "Hexagone Cloud SAS",
        "Lumière Systèmes SA",
        "Seine Données Technologies",
        "Atelier Logiciel Lyon",
        "Azur Réseaux SAS",
        "Horizon Numérique France",
    ],
    sentences: &[
        "Des contrats d'API rigoureux évitent les régressions lors des déploiements continus.",
        "Des données synthétiques reproductibles facilitent le débogage des scénarios complexes.",
        "Le support multi-protocole unifie les tests HTTP, GraphQL, WebSocket et gRPC.",
        "Les percentiles de latence révèlent les goulots d'étranglement sous forte charge.",
        "Les fichiers texte favorisent des revues de code claires et transparentes.",
    ],
};

static ES_ES_DATASET: LocaleDataset = LocaleDataset {
    code: "es_ES",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::EsEs,
    sentence_joiner: " ",
    first_names: &[
        "Mateo", "Lucía", "Martín", "Sofía", "Hugo", "Martina", "Lucas", "María", "Leo",
        "Julia", "Daniel", "Paula", "Alejandro", "Valeria", "Pablo", "Carmen",
    ],
    last_names: &[
        "García", "Rodríguez", "González", "Fernández", "López", "Martínez", "Sánchez",
        "Pérez", "Gómez", "Martín", "Jiménez", "Ruiz", "Hernández", "Díaz", "Moreno", "Álvarez",
    ],
    email_locals: &[
        "mateo.garcia", "lucia.rodriguez", "martin.gonzalez", "sofia.fernandez", "hugo.lopez",
        "martina.martinez", "lucas.sanchez", "maria.perez", "paula.gomez", "carmen.ruiz",
    ],
    email_domains: &["example.es", "simmock.dev", "mail.example.es", "demo.example.eu"],
    cities: &[
        "Madrid", "Barcelona", "Valencia", "Sevilla", "Zaragoza", "Málaga", "Bilbao",
        "Alicante", "Valladolid", "Granada",
    ],
    provinces: &[
        "Comunidad de Madrid", "Cataluña", "Comunidad Valenciana", "Andalucía", "Aragón",
        "País Vasco", "Castilla y León", "Galicia",
    ],
    streets: &[
        "Gran Vía", "Paseo de la Castellana", "Avinguda Diagonal", "Calle de Alcalá",
        "Calle Colón", "Avenida de la Constitución", "Calle Mayor", "Paseo de Gracia",
    ],
    companies: &[
        "Soluciones Nube Ibérica S.L.",
        "Datos del Sur Tecnología",
        "Vértice Software Madrid S.A.",
        "Puente Digital Barcelona",
        "Altamar Sistemas S.L.",
        "Cima Ingeniería de Datos",
    ],
    sentences: &[
        "Los contratos de interfaz bien definidos aceleran la integración entre equipos.",
        "Los generadores con semilla fija garantizan pruebas repetibles en cada ejecución.",
        "Las plantillas locales permiten simular respuestas realistas sin exponer datos reales.",
        "El aislamiento de procesos mantiene fluida la interfaz durante pruebas de carga.",
        "Los archivos en texto plano simplifican el control de versiones en el repositorio.",
    ],
};

static PT_BR_DATASET: LocaleDataset = LocaleDataset {
    code: "pt_BR",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::PtBr,
    sentence_joiner: " ",
    first_names: &[
        "Miguel", "Helena", "Arthur", "Alice", "Gael", "Laura", "Heitor", "Manuela", "Theo",
        "Valentina", "Davi", "Sophia", "Gabriel", "Isabella", "Bernardo", "Luísa",
    ],
    last_names: &[
        "Silva", "Santos", "Oliveira", "Souza", "Rodrigues", "Ferreira", "Alves", "Pereira",
        "Lima", "Gomes", "Costa", "Ribeiro", "Martins", "Carvalho", "Almeida", "Lopes",
    ],
    email_locals: &[
        "miguel.silva", "helena.santos", "arthur.oliveira", "alice.souza", "gael.rodrigues",
        "laura.ferreira", "heitor.alves", "manuela.pereira", "gabriel.lima", "luisa.costa",
    ],
    email_domains: &["example.com.br", "simmock.dev", "mail.example.com.br", "demo.example.org"],
    cities: &[
        "São Paulo", "Rio de Janeiro", "Belo Horizonte", "Curitiba", "Porto Alegre",
        "Florianópolis", "Brasília", "Recife", "Salvador", "Campinas",
    ],
    provinces: &[
        "São Paulo", "Rio de Janeiro", "Minas Gerais", "Paraná", "Rio Grande do Sul",
        "Santa Catarina", "Distrito Federal", "Pernambuco", "Bahia",
    ],
    streets: &[
        "Avenida Paulista", "Avenida Atlântica", "Avenida Afonso Pena", "Rua XV de Novembro",
        "Avenida Ipiranga", "Rua Oscar Freire", "Avenida Beira-Mar", "Rua da Praia",
    ],
    companies: &[
        "Nuvem Brasil Tecnologia Ltda.",
        "Horizonte Dados S.A.",
        "Ponte Digital Sistemas",
        "Atlântico Software Lab",
        "Vértice Engenharia Cloud",
        "Estrela Sul Plataformas",
    ],
    sentences: &[
        "Contratos claros entre serviços evitam falhas inesperadas em produção.",
        "Dados sintéticos determinísticos tornam os testes automatizados totalmente reproduzíveis.",
        "A execução multiprotocolo valida fluxos completos em um único cenário.",
        "Relatórios de latência por percentil mostram o comportamento real sob carga.",
        "Arquivos de projeto em texto puro facilitam a revisão em equipe.",
    ],
};

static RU_RU_DATASET: LocaleDataset = LocaleDataset {
    code: "ru_RU",
    name_order: NameOrder::GivenFirstSpace,
    style: LocaleStyle::RuRu,
    sentence_joiner: " ",
    first_names: &[
        "Александр", "София", "Максим", "Анна", "Артём", "Мария", "Михаил", "Виктория",
        "Даниил", "Алиса", "Иван", "Полина", "Дмитрий", "Дарья", "Кирилл", "Елена",
    ],
    last_names: &[
        "Иванов", "Смирнов", "Кузнецов", "Попов", "Васильев", "Петров", "Соколов", "Михайлов",
        "Новиков", "Фёдоров", "Морозов", "Волков", "Алексеев", "Лебедев", "Семёнов", "Егоров",
    ],
    email_locals: &[
        "alexander.ivanov", "sofia.smirnova", "maxim.kuznetsov", "anna.popova", "artem.vasiliev",
        "maria.petrova", "mikhail.sokolov", "ivan.novikov", "dmitry.morozov", "elena.volkova",
    ],
    email_domains: &["example.ru", "simmock.dev", "mail.example.ru", "demo.example.org"],
    cities: &[
        "Москва", "Санкт-Петербург", "Новосибирск", "Екатеринбург", "Казань", "Нижний Новгород",
        "Самара", "Ростов-на-Дону", "Воронеж", "Краснодар",
    ],
    provinces: &[
        "Московская область", "Ленинградская область", "Новосибирская область",
        "Свердловская область", "Республика Татарстан", "Нижегородская область",
        "Самарская область", "Ростовская область",
    ],
    streets: &[
        "Тверская улица", "Невский проспект", "Красный проспект", "улица Ленина",
        "улица Баумана", "Большая Покровская улица", "Московский проспект", "Садовая улица",
    ],
    companies: &[
        "ООО Северный Облачный Сервис",
        "АО Авангард Технологии",
        "ООО Горизонт Данных",
        "НПО Вектор Софт",
        "ООО Ладога Системы",
        "АО Нева Цифровые Решения",
    ],
    sentences: &[
        "Контрактное тестирование помогает выявлять несовместимости API до выхода в продакшен.",
        "Детерминированная генерация данных обеспечивает полную повторяемость сценариев проверки.",
        "Единый движок шаблонов поддерживает локализованные форматы без внешних зависимостей.",
        "Изолированные рабочие процессы защищают интерфейс при нагрузочном тестировании.",
        "Текстовое хранение спецификаций упрощает совместное ревью изменений в репозитории.",
    ],
};

#[cfg(test)]
mod tests {
    use rand::rngs::SmallRng;
    use rand::SeedableRng;

    use super::{dataset_for_locale, dataset_or_fallback, text, MAX_TEXT_LENGTH, MIN_TEXT_LENGTH};
    use crate::locales::EMBEDDED_LOCALES;

    #[test]
    fn all_twelve_embedded_locales_have_dedicated_datasets() {
        assert_eq!(EMBEDDED_LOCALES.len(), 12);
        let mut rng = SmallRng::seed_from_u64(42);

        for locale in &EMBEDDED_LOCALES {
            let dataset = dataset_for_locale(locale.code.as_ref())
                .unwrap_or_else(|| panic!("missing dataset for locale {}", locale.code));
            assert_eq!(dataset.code, locale.code.as_ref());

            for _ in 0..50 {
                let first = dataset.first_name(&mut rng);
                let last = dataset.last_name(&mut rng);
                let full = dataset.name(&mut rng);
                let phone = dataset.phone(&mut rng);
                let email = dataset.email(&mut rng);
                let address = dataset.address(&mut rng);
                let city = dataset.city(&mut rng);
                let province = dataset.province(&mut rng);
                let company = dataset.company(&mut rng);
                let sentence = dataset.sentence(&mut rng);
                let paragraph = dataset.paragraph(&mut rng);
                let short_text = text(dataset, &mut rng, Some(50));

                for (field, value) in [
                    ("first_name", &first),
                    ("last_name", &last),
                    ("name", &full),
                    ("phone", &phone),
                    ("email", &email),
                    ("address", &address),
                    ("city", &city),
                    ("province", &province),
                    ("company", &company),
                    ("sentence", &sentence),
                    ("paragraph", &paragraph),
                    ("text", &short_text),
                ] {
                    assert!(
                        !value.trim().is_empty(),
                        "{field} for {} must not be empty",
                        locale.code
                    );
                    assert_eq!(
                        value,
                        value.trim(),
                        "{field} for {} must not have leading/trailing whitespace",
                        locale.code
                    );
                }

                assert!(
                    email.is_ascii(),
                    "email `{email}` for {} must be pure ASCII",
                    locale.code
                );
                assert_eq!(
                    email,
                    email.to_ascii_lowercase(),
                    "email `{email}` must be lowercase"
                );
                let (local, domain) = email
                    .split_once('@')
                    .unwrap_or_else(|| panic!("email `{email}` missing '@'"));
                assert!(!local.is_empty());
                assert!(
                    local.bytes().all(|b| b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'_' | b'-')),
                    "email local `{local}` has invalid chars"
                );
                assert!(
                    domain.contains('.') && !domain.starts_with('.') && !domain.ends_with('.'),
                    "email domain `{domain}` invalid"
                );
                assert_eq!(short_text.chars().count(), 50);
            }
        }

        assert!(dataset_for_locale("xx_XX").is_none());
        assert_eq!(dataset_or_fallback("xx_XX").code, "en");
    }

    #[test]
    fn name_ordering_follows_cultural_conventions() {
        let mut rng = SmallRng::seed_from_u64(7);
        for cjk in ["zh_CN", "zh_TW", "ja_JP", "ko_KR"] {
            let ds = dataset_for_locale(cjk).expect("cjk locale");
            let full = ds.name(&mut rng);
            assert!(
                !full.contains(' '),
                "CJK name `{full}` for {cjk} should not contain space"
            );
        }
        for western in ["en", "en_US", "en_GB", "de_DE", "fr_FR", "es_ES", "pt_BR", "ru_RU"] {
            let ds = dataset_for_locale(western).expect("western locale");
            let full = ds.name(&mut rng);
            assert!(
                full.contains(' '),
                "Western/Russian name `{full}` for {western} should contain space between first and last"
            );
        }
    }

    #[test]
    fn text_clamps_bounds_safely_across_utf8_locales() {
        let mut rng = SmallRng::seed_from_u64(99);
        for code in ["zh_CN", "ja_JP", "ko_KR", "ru_RU", "en_US"] {
            let ds = dataset_for_locale(code).expect("locale");

            let huge = text(ds, &mut rng, Some(10_000_000));
            let huge_chars = huge.chars().count();
            assert_eq!(
                huge_chars, MAX_TEXT_LENGTH,
                "huge text len {huge_chars} should clamp to {MAX_TEXT_LENGTH} for {code}"
            );

            let tiny = text(ds, &mut rng, Some(2));
            assert_eq!(tiny.chars().count(), MIN_TEXT_LENGTH);

            let zero = text(ds, &mut rng, Some(0));
            assert!(!zero.trim().is_empty());
            assert_eq!(zero.chars().count(), 100);

            let neg = text(ds, &mut rng, Some(-5));
            assert!(!neg.trim().is_empty());
            assert_eq!(neg.chars().count(), 100);

            let default_text = ds.text(&mut rng, None);
            assert_eq!(default_text.chars().count(), 100);
        }
    }
}
