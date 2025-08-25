import 'dart:typed_data';
import 'dart:math';
import 'package:pointycastle/export.dart';
import 'cfb8keyutils.dart';

Uint8List encryptCFB8WithKey(Uint8List plain, String keyName) {
  final key = getCurrentKey('cipher/$keyName');
  return encryptCFB8(plain, key);
}
/// Encipher the given "plain" bytes using "key"
Uint8List encryptCFB8 (Uint8List plain, Uint8List key) {
  final blockSizeBytes = 16; // for AES 256 CFB8
  //print('input: ${String.fromCharCodes(plain)}');
  final randy = Random();
  final iv = Uint8List(16);
  final leader = Uint8List(16);
  for(int i = 0; i < 16; i++) {
    iv[i] = randy.nextInt(256);
    leader[i] = randy.nextInt(256);
  }
  // print('IV:$iv');
  final params = ParametersWithIV(KeyParameter(key), iv);
  final enc = BlockCipher('AES/CFB-8');
  enc.init(true, params);
  // add the necessary padding to the end and get the final length for output
  // which must be a multiple of 16 bytes
  // int blocks = 0;
  // double dblocks = plain.length / 16;
  // blocks = dblocks.toInt();
  // print('blocks: $blocks');
  final pad = blockSizeBytes - (plain.length % blockSizeBytes);
  // use a BytesBuilder to create the padded bytes, then convert 
  // back to Uint8Buffer with .takeBytes(), which erases them from the buffer
  // internally, which is also good for COMSEC
  var input = BytesBuilder();
  // lead with the random throwaway leader bytes used by the IV to right itself
  input.add(leader); 
  // add original bytes of input data
  input.add(plain);
  // then pad the original bytes out to full block size length for last block
  if(pad > 0) {
    // blocks += 1;
    for(int p = 0; p < pad; ++p) {
      input.addByte(0);
    }
  }
  final pinput = input.takeBytes();
  // print('pinput: ${pinput.length - 16} - $pinput');
  // print('${pinput.length} Should be multiple of 16: ${pinput.length%16 == 0}');
  // print('blocks: $blocks');
  final out = Uint8List(pinput.length); // output length equals input length
  var offset = 0;
  while (offset < pinput.length) {
    // the encode operation returns the block size used to increment "offset"
    offset += enc.processBlock(pinput, offset, out, offset);
  }
  return out; // an empty output (all zeros) means a failure to encrypt
}

Uint8List decryptCFB8WithKey(Uint8List cipher, String keyName) {
  final key = getCurrentKey('cipher/$keyName');
  return decryptCFB8(cipher, key);
}

/// Decrypt plain with CFB-8 cipher using provided key
Uint8List decryptCFB8 (Uint8List cipher, Uint8List key) {
  //print('d input $cipher'); // = ${String.fromCharCodes(cipher)}');
  final randy = Random();
  final iv = Uint8List(16);
  for(int i = 0; i < 16; i++) {
    iv[i] = randy.nextInt(256);
  }
  // print('d IV:$iv');
  final params = ParametersWithIV(KeyParameter(key), iv);
  final decipher = BlockCipher('AES/CFB-8');
  decipher.init(false, params); // decrypt mode
  final out = Uint8List(cipher.length);
  var offset = 0;
  while (offset < cipher.length) {
    offset += decipher.processBlock(cipher, offset, out, offset);
  }
  // remove the sacrificial leader byte block of 16 bytes to 
  // only leave the deciphered original bytes
  return out.sublist(16);
}

// returns a new list with zeros padding on the end of the original bytes
// to fill out a final block size of bytes
Uint8List zeroPad(Uint8List bytes, int blockSizeBytes) {
  final padLength = blockSizeBytes - (bytes.length % blockSizeBytes);
  // setAll puts the original bytes at the beginning
  final padded = Uint8List(bytes.length + padLength)..setAll(0, bytes);
  // then append up to 15 zeros to fill out the final block
  for(int i = 0; i < padLength; ++i) {
    padded[blockSizeBytes + i] = 0;
  }
  return padded;
}
