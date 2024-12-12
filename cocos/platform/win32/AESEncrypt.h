#ifndef AESEncrypt_H_
#define AESEncrypt_H_

#include "CryptoPP/Include/aes.h"
#include "CryptoPP/Include/default.h"
#include "CryptoPP/Include/files.h"
#include "CryptoPP/Include/osrng.h"

using namespace CryptoPP;

#include <string>
using namespace std;

/*
*调用方式  AESEncrypt::getInstance()
*资源加密，引入参考 http://blog.csdn.net/interwish/article/details/8741334 
*版本 cryptopp562
*/
class AESEncrypt
{
protected:
	AESEncrypt();

public:
	~AESEncrypt();

	//获取单例模式
	static AESEncrypt* getInstance();

	//加密字符串
	string Encrypt(const string &plainText);
	//解密字符串
	string Decrypt(const string &cipher);
	//加密文件
	bool FileEncrypt(const string & inFilename);
	//解密文件(文件到文件)
	bool FileDecrypt(const string & DecFilename);

	//获取一个秘钥对返回的是  KEY|IV ，一般还没有秘钥的时候可以调用这个随机生成一对
	string GenerateKey();

private:

	byte * key;
	byte * iv;
	int key_length;
	void SetKey(byte * key, byte * iv, int length);

	void  Byte16ToUnsignedChar(string str,unsigned char* key);

	string  ConstUnsignedCharTo16(const unsigned char* key,int len);

	void  StringToReplace(string& s1,const string s2,const string s3);

	static AESEncrypt* _myAESEncrypt;
};

#endif /* AES_H_ */