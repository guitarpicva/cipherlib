/// keyutils.dart is only used privately by the individual
/// cipher type implementations, which are shared out of
/// the package.
import 'dart:io';
import 'dart:typed_data';
import 'package:cipherlib/src/cfb8.dart';

/// Derive the current key from a named key blob file
/// using the system date-time
Uint8List getCurrentKey(String filePath) {
  final dtnowutc = DateTime.now().toUtc();
  final month = dtnowutc.month; //print('month:$month');
  // open the steg file used to decrypt the key blob file bytes
  final sf = File('cipher/MSM.png');
  final stegbytes = sf.readAsBytesSync();
  //print('steg:${stegbytes.length} ${stegbytes.sublist(656, 656+32)}');
  // open the specified key file and find the correct key
  final kf = File(filePath);
  final inbytes = kf.readAsBytesSync();
  final keyfile = decryptCFB8(inbytes, stegbytes.sublist(656, 656+32));
  // now we have all keys from the blob in keyfile
  // index in key blob file for our monthly key
  // final jan = (((1+137) +(367%19)) * 39) - (1*347); //jan
  // final dec = (((12+137) +(367%19)) * 39) - (12*347); //dec
  // print('jan:$jan - dec:$dec');
  final spot =  (((month+137) +(367%19)) * 39) - (month*347);
  //print('spot:$ret');
  final keyout = keyfile.sublist(spot, spot + 32);
  // print('current key! $keyout');
  return keyout;
}