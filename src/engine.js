/* Num Scam Check engine: rule-based scam signal detector for Nepal (runs fully in the browser) */
(function (root) {
  'use strict';

  // Official domains we are confident about (registrable domain or suffix)
  var OFFICIAL = ['esewa.com.np', 'khalti.com', 'imepay.com.np', 'fonepay.com', 'connectips.com', 'daraz.com.np',
    'ntc.net.np', 'nepaltelecom.np', 'ncell.axiata.com', 'nrb.org.np', 'nepalpolice.gov.np', 'gov.np', 'nabilbank.com',
    'facebook.com', 'google.com', 'youtube.com', 'num.com.np'];
  var BRANDS = [
    { key: 'esewa', name: 'eSewa', re: /e\s?-?sewa|इसेवा|ई-?सेवा/i },
    { key: 'khalti', name: 'Khalti', re: /khalti|खल्ती/i },
    { key: 'imepay', name: 'IME Pay', re: /ime\s?pay|आईएमई\s?पे/i },
    { key: 'fonepay', name: 'Fonepay', re: /fone\s?pay|फोनपे/i },
    { key: 'connectips', name: 'ConnectIPS', re: /connect\s?ips/i },
    { key: 'prabhupay', name: 'Prabhu Pay', re: /prabhu\s?pay/i },
    { key: 'daraz', name: 'Daraz', re: /daraz|दराज/i },
    { key: 'ncell', name: 'Ncell', re: /ncell|एनसेल/i },
    { key: 'ntc', name: 'Nepal Telecom', re: /\bntc\b|nepal\s?telecom|नेपाल\s?टेलिकम/i },
    { key: 'nrb', name: 'Nepal Rastra Bank', re: /\bnrb\b|rastra\s?bank|राष्ट्र\s?बैंक/i },
    { key: 'bank', name: 'a bank', re: /\bbank\b|बैंक/i }
  ];
  var SHORTENERS = ['bit.ly', 'tinyurl.com', 't.ly', 'cutt.ly', 'is.gd', 'rb.gy', 'shorturl.at', 'tiny.cc', 'ow.ly', 'goo.gl',
    's.id', 'rebrand.ly', 'bit.do', 't.co', 'short.gy', 'shorturl.asia', 'v.gd', 'qrco.de', 'lnkd.in', 'surl.li', 'tny.sh', 'u.to'];
  var BAD_TLDS = ['xyz', 'top', 'click', 'buzz', 'shop', 'online', 'site', 'live', 'icu', 'cyou', 'cfd', 'sbs', 'rest', 'monster',
    'work', 'loan', 'win', 'vip', 'club', 'fun', 'link', 'gq', 'tk', 'ml', 'ga', 'cf', 'bond', 'lat', 'cam', 'quest', 'help', 'support'];
  var FREE_HOSTS = ['blogspot.com', 'weebly.com', 'wixsite.com', '000webhostapp.com', 'firebaseapp.com', 'web.app', 'netlify.app',
    'vercel.app', 'github.io', 'pages.dev', 'glitch.me', 'ngrok.io', 'ngrok-free.app', 'sites.google.com', 'forms.gle', 'wordpress.com',
    'herokuapp.com', 'onrender.com', 'replit.app', 'godaddysites.com'];
  var TWO_PART = ['com.np', 'org.np', 'gov.np', 'edu.np', 'net.np', 'co.uk', 'org.uk', 'com.au', 'co.in', 'com.pk', 'com.bd'];

  // Signal rules. weight = points added once per rule; words = patterns (English, Romanized Nepali, Devanagari)
  var RULES = [
    { id: 'otp', w: 40, icon: '🔐',
      t: { np: 'OTP, PIN वा पासवर्ड माग्दैछ', en: 'Asks for your OTP, PIN or password' },
      d: { np: 'बैंक, eSewa, Khalti वा प्रहरीले कहिल्यै OTP, PIN वा पासवर्ड माग्दैनन्। यो माग्ने जो कोही ठग हो।',
           en: 'Banks, wallets and police never ask for your OTP, PIN or password. Anyone asking for it is a scammer.' },
      re: [/\botp\b/i, /one[\s-]?time[\s-]?pass/i, /\bm-?pin\b/i, /\bt-?pin\b/i, /\bpin\s?(code|number|no)\b/i, /\bcvv\b/i,
           /\bpassword\b/i, /verification code/i, /ओटिपी|ओ\.टि\.पी|पिन\s?कोड|पिन\s?नम्बर|पासवर्ड|गोप्य\s?कोड|कोड\s?(पठाउ|भन्नु|दिनु)/,
           /code\s?(pathau|bhan|dinu)/i, /\bpin\s?(pathau|bhan)/i] },
    { id: 'prize', w: 30, icon: '🎁',
      t: { np: 'चिठ्ठा, उपहार वा इनाम जितेको भन्छ', en: 'Says you won a lottery, prize or gift' },
      d: { np: 'तपाईंले भाग नै नलिएको चिठ्ठा जित्न सकिँदैन। "इनाम" भनेर पैसा वा विवरण माग्नु ठगीको सबैभन्दा पुरानो तरिका हो।',
           en: "You can't win a draw you never entered. 'Prize' messages that ask for money or details are a classic scam." },
      re: [/lottery/i, /lucky\s?(draw|winner|customer)/i, /\byou\s?(have\s?)?(won|win)\b/i, /\bwinner\b/i, /cash\s?prize/i,
           /\bprize\b/i, /\breward(s)?\b/i, /\bgift\s?(hamper|card|voucher|pack)/i, /congratulations?/i, /\bselected\b.*\b(win|prize|gift|reward)/i,
           /चिठ्ठा|चिट्ठा|लटरी|जित्नुभयो|जित्नु\s?भयो|उपहार|पुरस्कार|इनाम|बधाई\s?छ|भाग्यशाली/, /jitnu\s?bha/i, /chitth?a/i, /lottery\s?par/i] },
    { id: 'urgent', w: 15, icon: '⏰',
      t: { np: 'हतार गराउँछ वा धम्की दिन्छ', en: 'Creates urgency or threatens you' },
      d: { np: 'ठगहरूले सोच्ने समय नदिन "तुरुन्त", "२४ घण्टाभित्र", "खाता बन्द हुन्छ" जस्ता शब्द प्रयोग गर्छन्।',
           en: "Scammers rush you ('immediately', 'within 24 hours', 'account will be blocked') so you don't stop to think." },
      re: [/\burgent(ly)?\b/i, /immediately/i, /within\s?\d+\s?(hours?|hrs?|minutes?|mins?|days?)/i, /\btoday\s?only\b/i,
           /last\s?(chance|warning|day)/i, /(will|has\s?been|is)\s?(be\s?)?(blocked|suspended|closed|deactivated|terminated|frozen)/i,
           /\bexpire(s|d)?\b/i, /act\s?now/i, /तुरुन्त|तुरुन्तै|छिटो|आजै|आज\s?मात्र|२४\s?घण्टा|घण्टाभित्र|बन्द\s?हुने|बन्द\s?हुनेछ|ब्लक|रोक्का/,
           /turuntai|chhito|aajai/i] },
    { id: 'money', w: 25, icon: '💸',
      t: { np: 'पैसा, शुल्क वा अग्रिम भुक्तानी माग्छ', en: 'Asks you to pay money, a fee or a deposit' },
      d: { np: 'इनाम, जागिर, भिसा वा पार्सल पाउन अग्रिम शुल्क तिर्नुपर्छ भन्नु ठगीको मुख्य संकेत हो।',
           en: 'Having to pay first to get a prize, job, visa or parcel is the main sign of a scam.' },
      re: [/send\s?(the\s?)?(money|amount|rs\.?|npr|payment)/i, /(processing|registration|service|delivery|clearance|booking|verification|file|visa|tax)\s?(fee|charge)/i,
           /\badvance\s?(payment|fee|amount)?\b/i, /\bdeposit\b/i, /custom(s)?\s?(duty|charge|fee)/i, /transfer\s?(rs|npr|money|the\s?amount)/i,
           /pay\s?(rs\.?|npr|now|the\s?fee|first)/i, /pay\s?(the\s?|a\s?)?(fine|penalty)/i, /जरिवाना|दण्ड\s?रकम/, /पैसा\s?पठाउ|रकम\s?पठाउ|रकम\s?जम्मा|शुल्क|धरौटी|अग्रिम|भुक्तानी\s?गर्नु|भन्सार\s?शुल्क|जम्मा\s?गर्नुहोस्/,
           /paisa\s?pathau|rakam\s?pathau|shulka|sulka/i] },
    { id: 'job', w: 20, icon: '💼',
      t: { np: 'सजिलो जागिर, विदेश रोजगार वा भिसाको प्रलोभन', en: 'Easy job, foreign employment or visa offer' },
      d: { np: 'अनलाइन जागिर र विदेश रोजगारका नाममा हुने ठगी नेपालमा सबैभन्दा धेरै उजुरी आउने प्रकारमध्ये हो। श्रम स्वीकृति र इजाजतप्राप्त एजेन्सी जाँच्नुहोस्।',
           en: 'Online job and foreign employment scams are among the most reported in Nepal. Check for a licensed agency and official labour permit.' },
      re: [/job\s?offer/i, /work\s?from\s?home/i, /part[\s-]?time/i, /daily\s?(earning|income|salary|profit)/i, /earn\s?(rs\.?|npr|\$|money|\d)/i,
           /\bsalary\b/i, /\bwork\s?permit\b/i, /\bvisa\b/i, /\b(korea|japan|dubai|qatar|malaysia|canada|europe|romania|croatia|portugal|poland|australia|uk)\b.*\b(job|work|visa|demand)/i,
           /guaranteed\s?(job|visa)/i, /\b100\s?%\s?(visa|job|guarantee)/i, /विदेश|रोजगार|भिसा|जागिर|घरबाटै\s?काम|दैनिक\s?कमाई|तलब|डिमान्ड|लेबर/,
           /bidesh|rojgar|jagir|kamai/i] },
    { id: 'invest', w: 30, icon: '📈',
      t: { np: 'छिटो धनी बनाउने लगानी वा क्रिप्टो', en: 'Get-rich-quick investment or crypto' },
      d: { np: '"पैसा दोब्बर", "दैनिक नाफा ग्यारेन्टी" भन्ने कुनै पनि लगानी ठगी हो। SEBON/NRB बाट अनुमति छ कि छैन जाँच्नुहोस्।',
           en: "Anything promising 'double your money' or 'guaranteed daily profit' is a scam. Check SEBON/NRB approval." },
      re: [/double\s?(your\s?)?(money|investment|amount)/i, /guaranteed\s?(profit|return|income)/i, /daily\s?profit/i, /\bcrypto/i, /bitcoin/i,
           /\busdt\b/i, /binance/i, /\bforex\b/i, /trading\s?(signal|group|platform)/i, /\binvest(ment)?\b/i, /high\s?return/i,
           /दोब्बर|लगानी|नाफा|क्रिप्टो|बिटकोइन/, /dobbar|lagani|nafa/i] },
    { id: 'parcel', w: 20, icon: '📦',
      t: { np: 'पार्सल, कुरियर वा भन्सारको बहाना', en: 'Parcel, courier or customs excuse' },
      d: { np: '"तपाईंको पार्सल भन्सारमा रोकियो, शुल्क तिर्नुहोस्" भन्ने सन्देश नेपालमा धेरै प्रयोग हुने ठगी हो।',
           en: "'Your parcel is held at customs, pay a fee' is one of the most common scams in Nepal." },
      re: [/\bparcel\b/i, /\bpackage\b/i, /\bcourier\b/i, /delivery\s?(failed|pending|attempt)/i, /\bcustoms\b/i, /\b(dhl|fedex|ups)\b/i,
           /पार्सल|कुरियर|भन्सार|प्याकेज/, /parsal/i] },
    { id: 'kyc', w: 25, icon: '🪪',
      t: { np: 'KYC, खाता प्रमाणीकरण वा लगइन गर्न भन्छ', en: 'Asks you to update KYC, verify or log in' },
      d: { np: 'नक्कली "KYC अपडेट" वा "खाता प्रमाणित गर्नुहोस्" लिंकले तपाईंको लगइन चोरेर खाता खाली गर्छ। सधैं आधिकारिक एप आफैं खोल्नुहोस्।',
           en: "Fake 'update KYC' or 'verify your account' links steal your login and empty your account. Always open the official app yourself." },
      re: [/\bkyc\b/i, /verify\s?(your\s?)?(account|identity|details|wallet)/i, /update\s?(your\s?)?(details|information|account|kyc)/i,
           /re-?activate/i, /\blog\s?in\s?(here|now|to\s?your|at|using|below)\b|\blogin\s?(here|now|below)\b/i, /confirm\s?(your\s?)?(account|identity|details)/i, /unusual\s?(activity|login)/i,
           /suspicious\s?(activity|login|transaction)/i, /केवाईसी|प्रमाणित\s?गर्नु|विवरण\s?अपडेट|खाता\s?अपडेट|लगइन/] },
    { id: 'authority', w: 15, icon: '👮',
      t: { np: 'प्रहरी, अदालत वा सरकारी निकायको नाम', en: 'Uses the name of police, court or government' },
      d: { np: 'साइबर ब्यूरोले प्रहरीको नाममा नक्कली इमेल र कल आएको चेतावनी दिएको छ। प्रहरीले फोन/इमेलमा जरिवाना तिर्न भन्दैन।',
           en: "Nepal's Cyber Bureau has warned about fake emails and calls using police names. Police never ask you to pay a fine by phone or email." },
      re: [/\bpolice\b/i, /cyber\s?(bureau|cell|crime)/i, /\bcourt\b/i, /\bwarrant\b/i, /\barrest\b/i, /case\s?(has\s?been\s?)?filed/i,
           /\b(cib|ird|nta)\b/i, /प्रहरी|अदालत|पक्राउ|मुद्दा|वारेन्ट|साइबर\s?ब्यूरो/] },
    { id: 'remote', w: 35, icon: '🖥️',
      t: { np: 'एप इन्स्टल वा स्क्रिन सेयर गर्न भन्छ', en: 'Asks you to install an app or share your screen' },
      d: { np: 'AnyDesk, TeamViewer वा अज्ञात .apk फाइलले ठगलाई तपाईंको फोन नियन्त्रण गर्न दिन्छ। कहिल्यै इन्स्टल नगर्नुहोस्।',
           en: 'AnyDesk, TeamViewer or unknown .apk files let scammers control your phone. Never install them on request.' },
      re: [/anydesk/i, /teamviewer/i, /quick\s?support/i, /screen\s?shar/i, /\.apk\b/i, /install\s?(this|the)?\s?app/i, /download\s?(this|the)?\s?app/i,
           /एप\s?(डाउनलोड|इन्स्टल)|स्क्रिन\s?सेयर/] },
    { id: 'loan', w: 15, icon: '🏦',
      t: { np: 'बिना कागजात तुरुन्त ऋण', en: 'Instant loan with no documents' },
      d: { np: 'अनलाइन "तुरुन्त ऋण" एपहरूले शुल्क लिएर भाग्छन् वा तपाईंको फोटो/सम्पर्क दुरुपयोग गर्छन्।',
           en: "Online 'instant loan' offers often take a fee and disappear, or misuse your photos and contacts." },
      re: [/instant\s?loan/i, /loan\s?(approved|sanctioned|offer)/i, /no\s?(documents?|collateral|cibil)/i, /तुरुन्त\s?(ऋण|कर्जा)|ऋण\s?स्वीकृत|कर्जा\s?स्वीकृत/] },
    { id: 'sextortion', w: 30, icon: '📹',
      t: { np: 'भिडियो/फोटो भाइरल गर्ने धम्की', en: 'Threatens to leak a video or photo' },
      d: { np: 'पैसा नपठाउँदा भिडियो भाइरल गर्ने धम्की दिनु अपराध हो। पैसा नपठाउनुहोस्, प्रमाण राख्नुहोस् र प्रहरीलाई खबर गर्नुहोस्।',
           en: "Threatening to leak a video unless you pay is a crime. Don't pay, keep evidence, and report to police." },
      re: [/(private|nude|your)\s?(video|photos?)/i, /\b(viral|leak|expose)\b/i, /video\s?call\s?(recorded|recording)/i, /भिडियो\s?भाइरल|भाइरल\s?गर|फोटो\s?भाइरल|सार्वजनिक\s?गर्छु/] },
    { id: 'friend', w: 20, icon: '🆘',
      t: { np: 'नयाँ नम्बरबाट चिनेको मान्छेले आपतकालीन पैसा माग्छ', en: 'Someone you know asks for emergency money from a new number' },
      d: { np: 'ह्याक भएको खाता वा नयाँ नम्बरबाट "म हुँ, अस्पतालमा छु, पैसा पठाऊ" भन्नु सामान्य ठगी हो। पुरानै नम्बरमा फोन गरेर पक्का गर्नुहोस्।',
           en: "'It's me, I'm in hospital, send money' from a hacked account or new number is common. Call their old number to check." },
      re: [/(this\s?is\s?my|my)\s?new\s?number/i, /\bit'?s\s?me\b/i, /\bhospital\b/i, /\baccident\b/i, /lend\s?me|borrow/i, /in\s?trouble/i,
           /नयाँ\s?नम्बर|अस्पताल|दुर्घटना|सापटी|आपत/, /sapati|naya\s?number/i] },
    { id: 'freebie', w: 20, icon: '📶',
      t: { np: 'निःशुल्क डाटा, रिचार्ज वा अफर', en: 'Free data, recharge or giveaway' },
      d: { np: 'Ncell वा NTC का नाममा "फ्री डाटा/रिचार्ज" लिंक प्रायः नक्कली हुन्छन्। आधिकारिक एप वा *ड्याल कोडबाट मात्र अफर लिनुहोस्।',
           en: "'Free data/recharge' links using Ncell or NTC names are usually fake. Only take offers in the official app or dial codes." },
      re: [/free\s?(data|recharge|internet|\d+\s?gb|iphone|mobile)/i, /\bgiveaway\b/i, /claim\s?(now|your)/i, /निःशुल्क\s?(डाटा|रिचार्ज)|फ्री\s?(डाटा|रिचार्ज)/] },
    { id: 'offplatform', w: 10, icon: '📲',
      t: { np: 'WhatsApp/Telegram मा मात्र सम्पर्क गर्न भन्छ', en: 'Pushes you to WhatsApp, Telegram or a private chat' },
      d: { np: 'वास्तविक संस्थाले आधिकारिक च्यानल प्रयोग गर्छ। व्यक्तिगत WhatsApp/Telegram मा बोलाउनु शंकास्पद हो।',
           en: 'Real organisations use official channels. Being pulled into a private WhatsApp or Telegram chat is a warning sign.' },
      re: [/whats\s?app\s?(me|us|on|at|this|number)/i, /contact\s?(us\s?)?on\s?(whatsapp|telegram|viber|imo)/i, /\btelegram\b/i, /join\s?(our\s?)?(group|channel)/i,
           /\bimo\b/i, /ह्वाट्सएप|टेलिग्राम/] }
  ];

  function norm(s) { return (s || '').replace(/[​-‍﻿]/g, '').replace(/\s+/g, ' '); }

  function lev(a, b) {
    var m = a.length, n = b.length, d = [], i, j;
    if (Math.abs(m - n) > 3) return 9;
    for (i = 0; i <= m; i++) { d[i] = [i]; }
    for (j = 1; j <= n; j++) { d[0][j] = j; }
    for (i = 1; i <= m; i++) for (j = 1; j <= n; j++)
      d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    return d[m][n];
  }

  function regDomain(host) {
    var p = host.split('.');
    if (p.length <= 2) return host;
    var last2 = p.slice(-2).join('.');
    if (TWO_PART.indexOf(last2) >= 0) return p.slice(-3).join('.');
    return last2;
  }
  function endsWithDomain(host, d) { return host === d || host.slice(-(d.length + 1)) === '.' + d; }
  function isOfficial(host) { for (var i = 0; i < OFFICIAL.length; i++) if (endsWithDomain(host, OFFICIAL[i])) return true; return false; }

  function extractLinks(text) {
    var out = [], seen = {};
    var re = /\b((?:https?:\/\/|www\.)[^\s<>"'()]+|(?:[a-z0-9-]+\.)+(?:com|net|org|info|xyz|top|click|buzz|shop|online|site|live|icu|cyou|cfd|sbs|rest|monster|work|loan|win|vip|club|fun|link|gq|tk|ml|ga|cf|bond|lat|cam|quest|help|support|np|in|ly|gd|at|me|io|app|dev|co|cc|to|gl|id|asia|li|sh)(?:\/[^\s<>"'()]*)?)/gi;
    var m;
    while ((m = re.exec(text))) {
      var raw = m[1].replace(/[.,;:!?]+$/, '');
      if (/@/.test(text.charAt(m.index - 1))) continue; // part of an email address
      var u = raw;
      if (!/^https?:\/\//i.test(u)) u = 'http://' + u;
      var host = '';
      try { host = new URL(u).hostname.toLowerCase(); } catch (e) { var hm = u.match(/^https?:\/\/([^\/:?#]+)/i); host = hm ? hm[1].toLowerCase() : ''; }
      if (!host || seen[host + raw]) continue;
      seen[host + raw] = 1;
      out.push({ raw: raw, host: host, https: /^https:\/\//i.test(raw), index: m.index });
    }
    return out;
  }

  function analyzeLink(L, brandsInText) {
    var notes = [], pts = 0, h = L.host, rd = regDomain(h), tld = h.split('.').pop();
    var label = rd.split('.')[0];
    if (isOfficial(h)) {
      return { host: h, verdict: 'ok', pts: 0, notes: [{ np: 'आधिकारिक वेबसाइट जस्तो देखिन्छ', en: 'Looks like an official website' }] };
    }
    if (/^\d{1,3}(\.\d{1,3}){3}$/.test(h)) { pts += 30; notes.push({ np: 'नामको सट्टा IP नम्बर प्रयोग गरेको', en: 'Uses a raw IP address instead of a name' }); }
    if (/xn--/.test(h) || /[^\x00-\x7F]/.test(h)) { pts += 30; notes.push({ np: 'उस्तै देखिने अक्षर (punycode) प्रयोग गरेको', en: 'Uses look-alike characters (punycode)' }); }
    if (SHORTENERS.indexOf(rd) >= 0 || SHORTENERS.indexOf(h) >= 0) { pts += 20; notes.push({ np: 'छोटो लिंक: वास्तविक ठेगाना लुकाइएको', en: 'Short link hides the real address' }); }
    if (BAD_TLDS.indexOf(tld) >= 0) { pts += 15; notes.push({ np: '.' + tld + ' डोमेन ठगीमा धेरै प्रयोग हुन्छ', en: '.' + tld + ' domains are often used in scams' }); }
    for (var i = 0; i < FREE_HOSTS.length; i++) if (endsWithDomain(h, FREE_HOSTS[i])) { pts += 15; notes.push({ np: 'निःशुल्क होस्टिङमा बनाइएको पेज', en: 'Page built on a free hosting service' }); break; }
    if (h.split('.').length > 4) { pts += 10; notes.push({ np: 'धेरै सब-डोमेन भएको अनौठो ठेगाना', en: 'Unusually long address with many subdomains' }); }
    if (/@/.test(L.raw.replace(/^https?:\/\//i, ''))) { pts += 20; notes.push({ np: 'लिंकभित्र @ चिन्ह: वास्तविक ठेगाना लुकाउने चाल', en: 'Contains @, a trick to hide the real address' }); }
    if (!L.https && /^http:\/\//i.test(L.raw)) { pts += 5; notes.push({ np: 'सुरक्षित (https) छैन', en: 'Not secure (no https)' }); }
    // brand look-alike in domain
    var brandHit = null;
    var tokens = h.replace(/\.(com|net|org|np|xyz|top|online|site|info|app|me|io|co)$/g, '').split(/[.-]/);
    var keys = ['esewa', 'khalti', 'imepay', 'fonepay', 'connectips', 'prabhupay', 'daraz', 'ncell', 'nepaltelecom', 'nabil', 'nicasia', 'globalime', 'nepalpolice', 'nrb'];
    tokens.forEach(function (tk) {
      keys.forEach(function (k) {
        if (brandHit) return;
        if (tk.indexOf(k) >= 0 || (tk.length >= 5 && lev(tk, k) <= (k.length > 6 ? 2 : 1))) brandHit = k;
      });
    });
    if (brandHit) { pts += 40; notes.push({ np: '"' + brandHit + '" को नाम नक्कल गरेको, तर आधिकारिक वेबसाइट होइन', en: 'Imitates "' + brandHit + '" but is not the official website' }); }
    else if (brandsInText.length) { pts += 20; notes.push({ np: brandsInText.join(', ') + ' को नाम लिन्छ तर लिंक अर्कै वेबसाइटमा जान्छ', en: 'Mentions ' + brandsInText.join(', ') + ' but the link goes to a different website' }); }
    if (!notes.length) notes.push({ np: 'स्पष्ट खतरा देखिएन; तैपनि अज्ञात लिंक नखोल्नुहोस्', en: 'No obvious danger found; still avoid unknown links' });
    return { host: h, verdict: pts >= 30 ? 'bad' : (pts >= 10 ? 'warn' : 'unknown'), pts: pts, notes: notes };
  }

  function findPhones(text) {
    var out = [], m, re = /(\+\s?\d{1,3}[\s-]?)?\b\d[\d\s-]{6,13}\d\b/g;
    while ((m = re.exec(text))) {
      var digits = m[0].replace(/\D/g, '');
      var foreign = /^\+/.test(m[0].trim()) && !/^\+\s?977/.test(m[0].trim());
      if (digits.length >= 8) out.push({ raw: m[0].trim(), foreign: foreign, index: m.index });
    }
    return out;
  }

  function analyze(input) {
    var text = norm(input);
    var res = { score: 0, level: 'empty', flags: [], links: [], phones: [], matches: [], brands: [] };
    if (!text.trim()) return res;
    var total = 0, hit = {};
    RULES.forEach(function (r) {
      var found = [];
      r.re.forEach(function (re) {
        var g = new RegExp(re.source, re.flags.indexOf('g') >= 0 ? re.flags : re.flags + 'g'), m;
        while ((m = g.exec(text))) { if (!m[0]) { g.lastIndex++; continue; } found.push({ s: m.index, e: m.index + m[0].length, w: m[0] }); }
      });
      if (found.length) { hit[r.id] = found; }
    });
    // OTP messages that warn "do not share" are normal bank alerts, not requests
    if (hit.otp) {
      var otpText = text.replace(/(do\s?not|don'?t|never)\s?share[^.!\n]*/gi, ' ');
      var askShare = /(share|send|tell|give|forward|reply\s?with|provide)\s?(us\s?|me\s?)?(the\s?|your\s?|this\s?)?(otp|code|pin|password)|(otp|code|pin)\s?(pathau|bhan|dinu)|(ओटिपी|कोड|पिन|पासवर्ड)\s?(पठाउ|भन्नु|दिनु|बताउ)/i.test(otpText);
      var dontShare = /(do\s?not|don'?t|never)\s?share|कसैलाई\s?(पनि\s?)?(नदिनु|नभन्नु|सेयर\s?नगर्नु)|share\s?nagar/i.test(text);
      if (dontShare && !askShare) { hit.otpSafe = hit.otp; delete hit.otp; }
    }
    BRANDS.forEach(function (b) { if (b.re.test(text) && b.key !== 'bank') res.brands.push(b.name); });
    RULES.forEach(function (r) {
      if (!hit[r.id]) return;
      total += r.w;
      res.flags.push({ id: r.id, icon: r.icon, title: r.t, detail: r.d, weight: r.w, words: uniq(hit[r.id].map(function (x) { return x.w; })).slice(0, 4) });
      hit[r.id].forEach(function (x) { res.matches.push(x); });
    });
    // links
    var links = extractLinks(text);
    links.forEach(function (L) {
      var a = analyzeLink(L, res.brands);
      res.links.push(a);
      total += Math.min(a.pts, 50);
      res.matches.push({ s: L.index, e: L.index + L.raw.length, w: L.raw, link: a.verdict });
    });
    if (links.length && !res.links.some(function (l) { return l.verdict === 'ok'; }) && (hit.kyc || hit.prize || hit.money || hit.otp || hit.freebie)) {
      total += 10;
    }
    // phones
    res.phones = findPhones(text);
    if (res.phones.some(function (p) { return p.foreign; }) && (hit.money || hit.job || hit.prize || hit.invest)) {
      total += 10;
      res.flags.push({ id: 'foreign', icon: '🌐', weight: 10, words: res.phones.filter(function (p) { return p.foreign; }).map(function (p) { return p.raw; }).slice(0, 2),
        title: { np: 'विदेशी फोन नम्बरबाट प्रस्ताव', en: 'Offer comes from a foreign phone number' },
        detail: { np: 'नेपालको संस्था हो भन्छ तर विदेशी नम्बर (+977 बाहेक) प्रयोग गर्छ भने ठगी हुने सम्भावना धेरै हुन्छ।',
                  en: 'A Nepali offer sent from a non-Nepal (+977) number is a strong warning sign.' } });
    }
    // combinations that are almost always scams
    var combos = [
      ['prize', 'money', { np: 'इनाम पाउन पहिले पैसा तिर्न भन्छ: यो सधैं ठगी हो', en: 'You must pay to receive a prize: this is always a scam' }],
      ['job', 'money', { np: 'जागिर/भिसाका लागि अग्रिम पैसा माग्छ', en: 'Wants money up front for a job or visa' }],
      ['parcel', 'money', { np: 'पार्सल छुटाउन शुल्क माग्छ', en: 'Wants a fee to release a parcel' }],
      ['kyc', 'urgent', { np: 'हतार गराएर खाता प्रमाणित गर्न भन्छ', en: 'Rushes you to verify your account' }],
      ['otp', 'urgent', { np: 'हतार गराएर कोड माग्छ', en: 'Rushes you to share a code' }],
      ['authority', 'money', { np: 'प्रहरी/अदालतको नाममा पैसा माग्छ', en: 'Demands money in the name of police or court' }],
      ['invest', 'offplatform', { np: 'नाफाको लोभ देखाएर निजी ग्रुपमा तान्छ', en: 'Lures you into a private group with profit promises' }],
      ['friend', 'money', { np: 'आपतको बहानामा पैसा माग्छ', en: 'Asks for money with an emergency story' }]
    ];
    res.combos = [];
    combos.forEach(function (c) { if (hit[c[0]] && hit[c[1]]) { total += 15; res.combos.push(c[2]); } });
    if (hit.otpSafe) res.note = { np: 'यो सामान्य बैंक/वालेट सूचना जस्तो देखिन्छ, जसले "कोड कसैलाई नदिनुहोस्" भन्छ। तैपनि कोड कसैलाई नदिनुहोस्।',
                                  en: "This looks like a normal bank or wallet alert telling you not to share your code. Still, never share it." };
    res.score = Math.max(0, Math.min(100, total));
    res.level = res.score >= 70 ? 'scam' : res.score >= 45 ? 'likely' : res.score >= 20 ? 'careful' : 'low';
    res.flags.sort(function (a, b) { return b.weight - a.weight; });
    res.matches.sort(function (a, b) { return a.s - b.s; });
    res.text = text;
    return res;
  }
  function uniq(a) { var o = [], s = {}; a.forEach(function (x) { var k = x.toLowerCase(); if (!s[k]) { s[k] = 1; o.push(x); } }); return o; }

  var api = { analyze: analyze, extractLinks: extractLinks, regDomain: regDomain, RULES: RULES };
  if (typeof module !== 'undefined' && module.exports) module.exports = api; else root.NumScan = api;
})(this);
