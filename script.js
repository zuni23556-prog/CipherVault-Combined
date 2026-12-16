// CipherVault combined application.
// Algorithm functions are adapted from the five group-member ZIP submissions.

const $ = (id) => document.getElementById(id);
const algorithm = $('algorithm');
const operation = $('operation');
const keyInput = $('keyInput');
const keyLabel = $('keyLabel');
const keyInfo = $('keyInfo');
const messageInput = $('messageInput');
const messageLabel = $('messageLabel');
const processButton = $('processButton');
const resultOutput = $('resultOutput');
const generatedKeyWrap = $('generatedKeyWrap');
const generatedKey = $('generatedKey');
const notice = $('notice');

function showNotice(message, error = false) {
  notice.textContent = message;
  notice.classList.toggle('error', error);
}
function updateInterface() {
  const a = algorithm.value, mode = operation.value;
  const info = {
    caesar: ['Shift key', 'Enter a whole-number shift from 0 to 25.', 'Example: 3'],
    playfair: ['Keyword', 'Enter a keyword. J is treated as I; spaces and punctuation are removed by this classical cipher.', 'Example: MONARCHY'],
    hill: ['3 × 3 matrix key', 'Enter exactly 9 letters A–Z. The key matrix must have an invertible determinant modulo 26.', 'Example: GYBNQKURP'],
    railfence: ['Number of rails', 'Enter a positive whole number of rails.', 'Example: 3'],
    otp: ['Secret key (Base64)', mode === 'encrypt' ? 'A fresh random key is generated automatically. Save it; never reuse it.' : 'Paste the exact Base64 secret key generated during encryption. This field is compulsory.', 'Paste your secret key here']
  }[a];
  keyLabel.textContent = info[0]; keyInfo.textContent = info[1]; keyInput.placeholder = info[2];
  const isOtpEncrypt = a === 'otp' && mode === 'encrypt';
  keyInput.classList.toggle('hidden', isOtpEncrypt);
  keyLabel.classList.toggle('hidden', isOtpEncrypt);
  messageLabel.textContent = mode === 'encrypt' ? 'Plaintext' : 'Ciphertext';
  messageInput.placeholder = mode === 'encrypt' ? 'Enter the message you want to encrypt...' : 'Paste the ciphertext you want to decrypt...';
  processButton.textContent = mode === 'encrypt' ? 'Encrypt message' : 'Decrypt message';
  $('resultLabel').textContent = mode === 'encrypt' ? 'Ciphertext / output' : 'Decrypted plaintext';
  generatedKeyWrap.classList.add('hidden'); generatedKey.value = '';
  resultOutput.value = ''; showNotice('');
}

// 1. Caesar Cipher — GeeksforGeeks character-shift approach from the submitted project.
function caesarEncrypt(text, shift) {
  let result = '';
  for (const char of text) {
    const code = char.charCodeAt(0);
    if (code >= 65 && code <= 90) result += String.fromCharCode(((code - 65 + shift) % 26) + 65);
    else if (code >= 97 && code <= 122) result += String.fromCharCode(((code - 97 + shift) % 26) + 97);
    else result += char;
  }
  return result;
}

// 2. Playfair Cipher — functions adapted from CipherLab/playfair.js.
function playfairMatrix(keyword) {
  keyword = keyword.toUpperCase().replace(/J/g, 'I');
  let letters = '';
  for (const ch of keyword) if (ch >= 'A' && ch <= 'Z' && !letters.includes(ch)) letters += ch;
  for (const ch of 'ABCDEFGHIKLMNOPQRSTUVWXYZ') if (!letters.includes(ch)) letters += ch;
  return Array.from({length: 5}, (_, r) => letters.slice(r * 5, r * 5 + 5).split(''));
}
function playfairPrepare(text) {
  text = text.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '');
  const pairs = []; let i = 0;
  while (i < text.length) {
    const first = text[i]; let second = text[i + 1];
    if (!second) { second = 'X'; i++; }
    else if (first === second) { second = first === 'X' ? 'Q' : 'X'; i++; }
    else i += 2;
    pairs.push(first + second);
  }
  return pairs;
}
function playfairTransform(text, keyword, decrypting) {
  const matrix = playfairMatrix(keyword);
  const source = decrypting ? text.toUpperCase().replace(/J/g, 'I').replace(/[^A-Z]/g, '') : null;
  const pairs = decrypting ? (source.length % 2 ? (() => { throw new Error('Playfair ciphertext must contain an even number of letters.'); })() : source.match(/.{2}/g) || []) : playfairPrepare(text);
  const locate = (letter) => { for (let r=0;r<5;r++) for(let c=0;c<5;c++) if(matrix[r][c]===letter) return [r,c]; throw new Error('Invalid Playfair character.'); };
  let output = '';
  for (const pair of pairs) {
    const [r1,c1] = locate(pair[0]), [r2,c2] = locate(pair[1]);
    const step = decrypting ? 4 : 1;
    if (r1 === r2) output += matrix[r1][(c1+step)%5] + matrix[r2][(c2+step)%5];
    else if (c1 === c2) output += matrix[(r1+step)%5][c1] + matrix[(r2+step)%5][c2];
    else output += matrix[r1][c2] + matrix[r2][c1];
  }
  return output;
}

// 3. Hill Cipher — 3x3 matrix/mod-26 implementation based on submitted Hill project.
function hillKeyMatrix(key) {
  const clean = key.toUpperCase().replace(/[^A-Z]/g, '');
  if (clean.length !== 9) throw new Error('Hill key must contain exactly 9 English letters (A–Z).');
  const m = Array.from({length:3}, (_,r) => Array.from({length:3}, (_,c) => clean.charCodeAt(r*3+c)-65));
  const det = m[0][0]*(m[1][1]*m[2][2]-m[1][2]*m[2][1])-m[0][1]*(m[1][0]*m[2][2]-m[1][2]*m[2][0])+m[0][2]*(m[1][0]*m[2][1]-m[1][1]*m[2][0]);
  const d = ((det%26)+26)%26;
  if (gcd(d,26)!==1) throw new Error(`Invalid Hill key: determinant modulo 26 is ${d}; it must be relatively prime to 26. Try GYBNQKURP.`);
  return m;
}
function gcd(a,b){while(b!==0)[a,b]=[b,a%b];return Math.abs(a);}
function modInverse26(a){a=((a%26)+26)%26;for(let x=1;x<26;x++)if((a*x)%26===1)return x;throw new Error('Hill key has no modular inverse.');}
function hillInverse(m){
  const det = ((m[0][0]*(m[1][1]*m[2][2]-m[1][2]*m[2][1])-m[0][1]*(m[1][0]*m[2][2]-m[1][2]*m[2][0])+m[0][2]*(m[1][0]*m[2][1]-m[1][1]*m[2][0]))%26+26)%26;
  const invDet=modInverse26(det);
  const cof=[
    [m[1][1]*m[2][2]-m[1][2]*m[2][1], -(m[1][0]*m[2][2]-m[1][2]*m[2][0]), m[1][0]*m[2][1]-m[1][1]*m[2][0]],
    [-(m[0][1]*m[2][2]-m[0][2]*m[2][1]), m[0][0]*m[2][2]-m[0][2]*m[2][0], -(m[0][0]*m[2][1]-m[0][1]*m[2][0])],
    [m[0][1]*m[1][2]-m[0][2]*m[1][1], -(m[0][0]*m[1][2]-m[0][2]*m[1][0]), m[0][0]*m[1][1]-m[0][1]*m[1][0]]
  ];
  // transpose cofactor matrix (adjugate), then multiply by determinant inverse
  return Array.from({length:3},(_,r)=>Array.from({length:3},(_,c)=>((cof[c][r]*invDet)%26+26)%26));
}
function hillRun(text,key,decrypting){
  const m=hillKeyMatrix(key), clean=text.toUpperCase().replace(/[^A-Z]/g,'');
  if(!clean)throw new Error('Enter at least one English letter for Hill Cipher.');
  if(decrypting && clean.length%3!==0)throw new Error('Hill ciphertext length must be a multiple of 3.');
  const prepared=decrypting?clean:clean+'X'.repeat((3-clean.length%3)%3);
  const matrix=decrypting?hillInverse(m):m; let out='';
  for(let i=0;i<prepared.length;i+=3){const block=prepared.slice(i,i+3);const v=[...block].map(ch=>ch.charCodeAt(0)-65);for(let r=0;r<3;r++){let sum=0;for(let c=0;c<3;c++)sum+=matrix[r][c]*v[c];out+=String.fromCharCode((((sum%26)+26)%26)+65);}}
  return out;
}

// 4. Rail Fence Cipher — functions adapted from submitted railfence.js.
function railPattern(length,rails){if(rails===1||rails>=length)return Array.from({length},(_,i)=>0);let pattern=[],rail=0,direction=1;for(let i=0;i<length;i++){pattern.push(rail);if(rail===0)direction=1;else if(rail===rails-1)direction=-1;rail+=direction;}return pattern;}
function railEncrypt(text,key){if(!Number.isInteger(key)||key<1)throw new Error('Rail Fence key must be a positive whole number.');if(key>500)throw new Error('For this demo, the number of rails cannot exceed 500.');if(key===1||key>=text.length)return text;const p=railPattern(text.length,key),rows=Array.from({length:key},()=>[]);for(let i=0;i<text.length;i++)rows[p[i]].push(text[i]);return rows.map(row=>row.join('')).join('');}
function railDecrypt(cipher,key){if(!Number.isInteger(key)||key<1)throw new Error('Rail Fence key must be a positive whole number.');if(key>500)throw new Error('For this demo, the number of rails cannot exceed 500.');if(key===1||key>=cipher.length)return cipher;const p=railPattern(cipher.length,key),counts=Array(key).fill(0);for(const r of p)counts[r]++;let rows=[],pos=0;for(let r=0;r<key;r++){rows[r]=cipher.slice(pos,pos+counts[r]).split('');pos+=counts[r];}const indexes=Array(key).fill(0);let out='';for(const r of p)out+=rows[r][indexes[r]++];return out;}

// 5. One-Time Pad — UTF-8 bytes + Web Crypto random key + XOR + Base64.
function bytesToBase64(bytes){let binary='';for(const b of bytes)binary+=String.fromCharCode(b);return btoa(binary);}
function base64ToBytes(value){if(!value||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value))throw new Error('Invalid Base64 format for secret key or ciphertext.');const binary=atob(value);const bytes=Uint8Array.from(binary,ch=>ch.charCodeAt(0));if(bytesToBase64(bytes)!==value)throw new Error('Invalid Base64 encoding.');return bytes;}
function xorBytes(data,key){if(data.length!==key.length)throw new Error('Ciphertext and secret key lengths do not match.');return Uint8Array.from(data,(b,i)=>b^key[i]);}
function otpEncrypt(text){const bytes=new TextEncoder().encode(text);if(bytes.length>65536)throw new Error('Message is too large. Maximum size is 65,536 bytes.');const key=new Uint8Array(bytes.length);crypto.getRandomValues(key);return {cipher:bytesToBase64(xorBytes(bytes,key)),key:bytesToBase64(key)};}
function otpDecrypt(cipher,key){const c=base64ToBytes(cipher),k=base64ToBytes(key);if(c.length!==k.length)throw new Error('Ciphertext and secret key lengths do not match.');if(c.length>65536)throw new Error('Message exceeds the maximum allowed size.');return new TextDecoder('utf-8',{fatal:true}).decode(xorBytes(c,k));}

function processMessage(){
  try{
    const a=algorithm.value, mode=operation.value, text=messageInput.value;
    if(text.length===0)throw new Error('Please enter a message first.');
    let result='';
    if(a==='caesar'){
      const k=Number(keyInput.value);if(!Number.isInteger(k)||k<0||k>25)throw new Error('Caesar key must be a whole number from 0 to 25.');
      result=caesarEncrypt(text,mode==='encrypt'?k:(26-k)%26);
    }else if(a==='playfair'){
      const k=keyInput.value.trim();if(!k)throw new Error('Playfair keyword is required.');
      result=playfairTransform(text,k,mode==='decrypt');
    }else if(a==='hill'){
      result=hillRun(text,keyInput.value,mode==='decrypt');
    }else if(a==='railfence'){
      const k=Number(keyInput.value);if(!Number.isInteger(k)||k<1)throw new Error('Rail Fence key must be a positive whole number.');
      result=mode==='encrypt'?railEncrypt(text,k):railDecrypt(text,k);
    }else if(a==='otp'){
      if(mode==='encrypt'){
        if(!crypto||!crypto.getRandomValues)throw new Error('Secure random key generation is unavailable in this browser. Open the deployed HTTPS website.');
        const pair=otpEncrypt(text);result=pair.cipher;generatedKey.value=pair.key;generatedKeyWrap.classList.remove('hidden');
        showNotice('Encrypted. Copy and securely save BOTH the ciphertext and secret key. Never reuse this key.');
      }else{
        const key=keyInput.value.trim();if(!key)throw new Error('Both ciphertext and secret key are compulsory for One-Time Pad decryption.');
        result=otpDecrypt(text.trim(),key);showNotice('Decryption successful.');
      }
    }
    resultOutput.value=result;
    if(!(a==='otp'&&mode==='encrypt'))showNotice(mode==='encrypt'?'Encryption successful.':'Decryption successful.');
  }catch(error){resultOutput.value='';generatedKeyWrap.classList.add('hidden');showNotice(error.message,true);}
}

algorithm.addEventListener('change',updateInterface);
operation.addEventListener('change',updateInterface);
processButton.addEventListener('click',processMessage);
$('clearButton').addEventListener('click',()=>{keyInput.value='';messageInput.value='';resultOutput.value='';generatedKey.value='';generatedKeyWrap.classList.add('hidden');showNotice('Fields cleared.');});
$('copyResult').addEventListener('click',async()=>{if(!resultOutput.value)return showNotice('There is no result to copy.',true);try{await navigator.clipboard.writeText(resultOutput.value);showNotice('Result copied to clipboard.');}catch{showNotice('Copy unavailable. Please select and copy the result manually.',true);}});
$('copyKey').addEventListener('click',async()=>{if(!generatedKey.value)return;try{await navigator.clipboard.writeText(generatedKey.value);showNotice('Secret key copied. Keep it private and never reuse it.');}catch{showNotice('Copy unavailable. Please copy the key manually.',true);}});
updateInterface();
