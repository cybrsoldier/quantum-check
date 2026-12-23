import nacl from 'tweetnacl';
function a() { const { box } = nacl; return box.keyPair(); }
function b(box: Rect) { box.open(2); }
