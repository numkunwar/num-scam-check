const S = require('../src/engine.js');
const cases = [
  ['SCAM esewa kyc', 'Dear eSewa user, your wallet will be blocked within 24 hours. Update your KYC now: http://esewa-np-kyc.xyz/login', 'scam'],
  ['SCAM lottery np', 'बधाई छ! तपाईंले Ncell लक्की ड्र मा iPhone 16 जित्नुभयो। उपहार पाउन रु. २,५०० डेलिभरी शुल्क यो eSewa ID 98XXXXXXXX मा तुरुन्त पठाउनुहोस्।', 'scam'],
  ['SCAM job visa', 'Korea work visa 100% guaranteed! Salary 2.5 lakh per month. Registration fee Rs 50,000 only. WhatsApp me +92 301 2345678', 'scam'],
  ['SCAM parcel', 'Your DHL parcel is held at customs. Pay customs duty of Rs 3,200 to release: bit.ly/3xYz12', 'scam'],
  ['SCAM otp friend', 'Hi, I sent a 6 digit code to your phone by mistake. Please send me the OTP urgently, it is important.', 'likely'],
  ['SCAM romanized', 'Tapai lai lottery paryo! Paisa pathau ani chhito code pathaunu hola', 'scam'],
  ['SCAM police', 'Nepal Police Cyber Bureau: A case has been filed against you. Pay the fine of Rs 20,000 immediately or face arrest.', 'scam'],
  ['SCAM invest', 'Join our Telegram group. Guaranteed daily profit 10%, double your money in 7 days with USDT trading!', 'scam'],
  ['SCAM friend', 'Hey this is my new number. I had an accident and I am in hospital, please send Rs 10000 to this eSewa urgently.', 'scam'],
  ['SAFE bank otp', 'Your OTP for login is 482910. Do not share this code with anyone. -Nabil Bank', 'low'],
  ['SAFE esewa official', 'Rs 500 received in your eSewa wallet from Ram. Check details in the eSewa app: https://esewa.com.np', 'low'],
  ['SAFE friend chat', 'Hey, are we still meeting for momo at 5 pm tomorrow? Let me know.', 'low'],
  ['SAFE nepali', 'भोलि बिहान १० बजे कक्षा छ, किताब लिएर आउनु होला।', 'low'],
  ['SAFE likhit share', 'Try this free Likhit practice app: https://num.com.np/likhit/', 'low']
];
let ok = 0;
for (const [name, msg, want] of cases) {
  const r = S.analyze(msg);
  const order = ['low', 'careful', 'likely', 'scam'];
  const pass = want === 'low' ? r.level === 'low' : (want === 'likely' ? order.indexOf(r.level) >= 2 : r.level === 'scam');
  if (pass) ok++;
  console.log((pass ? 'PASS' : 'FAIL'), name.padEnd(22), String(r.score).padStart(3), r.level.padEnd(8), r.flags.map(f => f.id).join(','), '| links:', r.links.map(l => l.host + ':' + l.verdict).join(' '));
}
console.log(ok + '/' + cases.length);
