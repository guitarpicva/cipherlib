import 'package:cipherlib/cipherlib.dart';
import 'dart:typed_data';
// import 'dart:math';

// import 'package:cipherlib/src/keyutils.dart';
void main() {  
  final clear = 'test bytes in to see how the CFB8 cipher works in pointycastle.  this should be fun!!!';
  print('original clear:${clear.length}:$clear');
  final clearlist = Uint8List.fromList(clear.codeUnits);
  final cipher = encryptCFB8WithKey(clearlist, 'key1.key');
  print('\nencrypted orig:${cipher.length}:${String.fromCharCodes(cipher)}');
  final decrypted = decryptCFB8WithKey(cipher, 'key1.key');
  print('\ndecrypted ${decrypted.length}:$decrypted');
  print('decrypted orig:${decrypted.length}:${String.fromCharCodes(decrypted)}');
}
