/**
 * High-Performance FlClash / Mihomo Override Script (Binary .mrs)
 *
 * Replaces flat linear rules & fixing DNS/Sniffer/Process bottlenecks:
 * - Uses O(1)/Trie binary .mrs rule-providers instead of 4000+ linear rules
 * - Disables find-process-mode (eliminates Windows process table queries)
 * - Removes naked GEOIP,CN,DIRECT without no-resolve (stops domestic DNS leaks/stalls)
 * - Fixes proxy-server-nameserver 127.0.0.1:7874 loopback & Sniffer HTTP port 80
 * - Preserves existing airport proxies, proxy-groups, hosts, and custom fake-ip-filter
 */
const main = (config) => {
  if (!config || typeof config !== "object") {
    return config;
  }

  // 1. Core performance tuning
  config["mode"] = "rule";
  config["unified-delay"] = true;
  config["tcp-concurrent"] = true;
  config["log-level"] = "error";
  config["find-process-mode"] = "off";
  config["keep-alive-idle"] = 60;
  config["keep-alive-interval"] = 30;
  config["disable-keep-alive"] = false;
  config["geodata-mode"] = false;
  config["geodata-loader"] = "standard";

  config["profile"] = {
    ...(config["profile"] || {}),
    "store-selected": true,
    "store-fake-ip": true,
  };

  // 2. TUN: never force-enable; if user enables TUN in UI, use high-speed system stack & PPPoE MTU
  if (config["tun"] && typeof config["tun"] === "object") {
    config["tun"] = {
      ...config["tun"],
      stack: "system",
      mtu: 1492,
    };
  }

  // 3. DNS: fast fake-ip without Hyper-V 172.19.x.x conflict & without 127.0.0.1:7874 loop
  const prevDns =
    config["dns"] && typeof config["dns"] === "object" ? config["dns"] : {};
  const existingFilters = Array.isArray(prevDns["fake-ip-filter"])
    ? prevDns["fake-ip-filter"]
    : [];
  const baseFilters = [
    "*.lan",
    "*.localdomain",
    "*.example",
    "*.invalid",
    "*.localhost",
    "*.test",
    "*.local",
    "*.home.arpa",
    "time.*.com",
    "time.*.gov",
    "time.*.edu.cn",
    "time.*.apple.com",
    "ntp.*.com",
    "+.pool.ntp.org",
    "time1.cloud.tencent.com",
    "stun.*.*",
    "stun.*.*.*",
    "*.msftconnecttest.com",
    "*.msftncsi.com",
    "connectivitycheck.gstatic.com",
    "connectivitycheck.android.com",
    "captive.apple.com",
    "mesu.apple.com",
    "swscan.apple.com",
    "localhost.ptlogin2.qq.com",
  ];
  const mergedFilters = Array.from(
    new Set([...existingFilters, ...baseFilters])
  );

  config["dns"] = {
    ...prevDns,
    enable: true,
    ipv6: false,
    "use-hosts": true,
    "respect-rules": false,
    "enhanced-mode": "fake-ip",
    "fake-ip-range": "198.18.0.0/15",
    "fake-ip-filter-mode": "blacklist",
    "fake-ip-filter": mergedFilters,
    "cache-algorithm": "lru",
    "default-nameserver": ["223.5.5.5", "119.29.29.29"],
    "proxy-server-nameserver": ["223.5.5.5", "119.29.29.29"],
    "direct-nameserver": ["223.5.5.5", "119.29.29.29"],
    nameserver: ["223.5.5.5", "119.29.29.29"],
    fallback: null,
  };

  // 4. Sniffer: fix HTTP port list (was mistakenly only 443) and keep TLS sniffing
  const prevSniffer =
    config["sniffer"] && typeof config["sniffer"] === "object"
      ? config["sniffer"]
      : {};
  config["sniffer"] = {
    ...prevSniffer,
    enable: true,
    "override-destination": true,
    "force-dns-mapping": true,
    "parse-pure-ip": false,
    sniff: {
      HTTP: {
        ports: [80, "8080-8880"],
        "override-destination": true,
      },
      TLS: {
        ports: [443, 8443],
        "override-destination": true,
      },
    },
  };

  // 5. Resolve user's existing proxy-groups safely without modifying them
  const groups = Array.isArray(config["proxy-groups"])
    ? config["proxy-groups"]
    : [];
  const groupSet = new Set(
    groups.map((g) => (g && g.name ? String(g.name) : "")).filter(Boolean)
  );
  const pickGroup = (preferred, fallback) =>
    groupSet.has(preferred) ? preferred : fallback;

  const defaultProxy = groupSet.has("Proxies")
    ? "Proxies"
    : groups[0] && groups[0].name
      ? groups[0].name
      : "DIRECT";
  const finalGroup = pickGroup("Final", defaultProxy);

  const gAI = pickGroup("OpenAI", pickGroup("AI", defaultProxy));
  const gYouTube = pickGroup("YouTube", defaultProxy);
  const gGoogle = pickGroup("Google", defaultProxy);
  const gGitHub = pickGroup("GitHub", defaultProxy);
  const gTelegram = pickGroup("Telegram", defaultProxy);
  const gBilibili = pickGroup("Bilibili", "DIRECT");
  const gNetflix = pickGroup("Netflix", defaultProxy);
  const gDisney = pickGroup("Disney", defaultProxy);
  const gHbo = pickGroup("Hbomax", pickGroup("HBO", defaultProxy));
  const gBahamut = pickGroup("Bahamut", defaultProxy);
  const gSpotify = pickGroup("Spotify", defaultProxy);
  const gSteam = pickGroup("Steam", defaultProxy);
  const gPayPal = pickGroup("PayPal", defaultProxy);
  const gMicrosoft = pickGroup("Microsoft", defaultProxy);
  const gApple = pickGroup("Apple", defaultProxy);

  // 6. Binary .mrs Rule Providers (Fastly CDN -> direct reachable without proxy)
  const mrsBase =
    "https://fastly.jsdelivr.net/gh/MetaCubeX/meta-rules-dat@meta/geo/";
  const makeMrs = (name, behavior, relPath) => ({
    type: "http",
    behavior,
    format: "mrs",
    url: mrsBase + relPath,
    path: "./ruleset/" + name + ".mrs",
    interval: 86400,
  });

  config["rule-providers"] = {
    private_domain: makeMrs("private_domain", "domain", "geosite/private.mrs"),
    private_ip: makeMrs("private_ip", "ipcidr", "geoip/private.mrs"),
    ai: makeMrs("ai", "domain", "geosite/category-ai-!cn.mrs"),
    youtube: makeMrs("youtube", "domain", "geosite/youtube.mrs"),
    google_domain: makeMrs("google_domain", "domain", "geosite/google.mrs"),
    google_ip: makeMrs("google_ip", "ipcidr", "geoip/google.mrs"),
    github: makeMrs("github", "domain", "geosite/github.mrs"),
    telegram_domain: makeMrs(
      "telegram_domain",
      "domain",
      "geosite/telegram.mrs"
    ),
    telegram_ip: makeMrs("telegram_ip", "ipcidr", "geoip/telegram.mrs"),
    bilibili: makeMrs("bilibili", "domain", "geosite/bilibili.mrs"),
    netflix_domain: makeMrs("netflix_domain", "domain", "geosite/netflix.mrs"),
    netflix_ip: makeMrs("netflix_ip", "ipcidr", "geoip/netflix.mrs"),
    disney: makeMrs("disney", "domain", "geosite/disney.mrs"),
    hbo: makeMrs("hbo", "domain", "geosite/hbo.mrs"),
    bahamut: makeMrs("bahamut", "domain", "geosite/bahamut.mrs"),
    spotify: makeMrs("spotify", "domain", "geosite/spotify.mrs"),
    steam: makeMrs("steam", "domain", "geosite/steam.mrs"),
    paypal: makeMrs("paypal", "domain", "geosite/paypal.mrs"),
    microsoft: makeMrs("microsoft", "domain", "geosite/microsoft.mrs"),
    apple: makeMrs("apple", "domain", "geosite/apple.mrs"),
    proxy_domain: makeMrs(
      "proxy_domain",
      "domain",
      "geosite/geolocation-!cn.mrs"
    ),
    cn_domain: makeMrs("cn_domain", "domain", "geosite/cn.mrs"),
    cn_ip: makeMrs("cn_ip", "ipcidr", "geoip/cn.mrs"),
  };

  // 7. Clean 39-rule routing table (15 custom rules + 23 .mrs RULE-SETs + MATCH)
  //    YouTube before Google; all ipcidr rules use no-resolve
  config["rules"] = [
    // User's preserved custom rules
    "DOMAIN,zte.home,DIRECT",
    "DOMAIN-SUFFIX,seagm.com,DIRECT",
    `DOMAIN-SUFFIX,antigravity.google,${gAI}`,
    `DOMAIN-SUFFIX,aistudio.google.com,${gAI}`,
    `DOMAIN-SUFFIX,makersuite.google.com,${gAI}`,
    `DOMAIN-SUFFIX,alkalimakersuite-pa.clients6.google.com,${gAI}`,
    `DOMAIN-SUFFIX,grok.com,${gAI}`,
    `DOMAIN-SUFFIX,cursor.com,${gAI}`,
    `DOMAIN-SUFFIX,poe.com,${gAI}`,
    `DOMAIN-SUFFIX,mistral.ai,${gAI}`,
    `DOMAIN-SUFFIX,cohere.com,${gAI}`,
    `DOMAIN-SUFFIX,huggingface.co,${gAI}`,
    `DOMAIN-SUFFIX,githubusercontent.com,${defaultProxy}`,
    `DOMAIN-SUFFIX,githubassets.com,${defaultProxy}`,
    `DOMAIN-SUFFIX,ghcr.io,${defaultProxy}`,
    // Binary .mrs rule-sets
    "RULE-SET,private_domain,DIRECT",
    "RULE-SET,private_ip,DIRECT,no-resolve",
    `RULE-SET,ai,${gAI}`,
    `RULE-SET,youtube,${gYouTube}`,
    `RULE-SET,google_domain,${gGoogle}`,
    `RULE-SET,google_ip,${gGoogle},no-resolve`,
    `RULE-SET,github,${gGitHub}`,
    `RULE-SET,telegram_domain,${gTelegram}`,
    `RULE-SET,telegram_ip,${gTelegram},no-resolve`,
    `RULE-SET,bilibili,${gBilibili}`,
    `RULE-SET,netflix_domain,${gNetflix}`,
    `RULE-SET,netflix_ip,${gNetflix},no-resolve`,
    `RULE-SET,disney,${gDisney}`,
    `RULE-SET,hbo,${gHbo}`,
    `RULE-SET,bahamut,${gBahamut}`,
    `RULE-SET,spotify,${gSpotify}`,
    `RULE-SET,steam,${gSteam}`,
    `RULE-SET,paypal,${gPayPal}`,
    `RULE-SET,microsoft,${gMicrosoft}`,
    `RULE-SET,apple,${gApple}`,
    `RULE-SET,proxy_domain,${defaultProxy}`,
    "RULE-SET,cn_domain,DIRECT",
    "RULE-SET,cn_ip,DIRECT,no-resolve",
    `MATCH,${finalGroup}`,
  ];

  return config;
};
