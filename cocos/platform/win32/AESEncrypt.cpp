//============================================================================
// Name        : MyAES.cpp
// Description : 本类将AES的加密，解密函数封装，直接调用即可对string进行加密or解密
//============================================================================
#include "AESEncrypt.h"
#include <io.h>

#include "CryptoPP/Include/aes.h"
#include "CryptoPP/Include/default.h"
#include "CryptoPP/Include/files.h"
#include "CryptoPP/Include/osrng.h"

#define  MyKey  "6F816E3930BA9E5F86172224E43B577D"      //秘钥,长度32位

#define  MyIV  "A6459B10BDA0E07426E212039732B048"     //长度32位

byte key1[16]={0};
byte iv1[16]={0};

using namespace CryptoPP;

AESEncrypt* AESEncrypt::_myAESEncrypt=nullptr;

AESEncrypt::AESEncrypt()
{
	Byte16ToUnsignedChar(MyKey,key1);
	Byte16ToUnsignedChar(MyIV,iv1);
	SetKey(key1, iv1, 16);
}

AESEncrypt::~AESEncrypt()
{

}

AESEncrypt* AESEncrypt::getInstance()
{
	if(_myAESEncrypt==nullptr)
	{
		_myAESEncrypt=new AESEncrypt();
	}
	return  _myAESEncrypt;
}


void  AESEncrypt::Byte16ToUnsignedChar(string str,unsigned char* key)
{
	if(str.size()%2!=0)
	{
		//如果不是2的倍数，表示这个字符串是不合法的
		return ;
	}

	int  value[]={0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15};
	string ABCValue="0123456789ABCDEF";	
	for(int i=0;i<str.size()/2;i++)
	{
		string  tmp=str.substr(i*2,2);
		key[i]=(unsigned char)(value[ABCValue.find(tmp[0])]*16+value[ABCValue.find(tmp[1])]);
	}
}


string  AESEncrypt::ConstUnsignedCharTo16(const unsigned char* key,int len)
{
	string  tmp="";
	char ch[10]="";
	for(int i=0;i<len;i++)
	{
		char ch[10]="";
		sprintf_s(ch,"%02X", key[i]);
		tmp+=ch;
	}
	return  tmp;
}

void  AESEncrypt::StringToReplace(string& s1,const string s2,const string s3)
{
	string::size_type pos=0;
	string::size_type a=s2.size();
	string::size_type b=s3.size();
	while((pos=s1.find(s2,pos))!=string::npos)
	{
		s1.replace(pos,a,s3);
		pos+=b;
	}
}



string AESEncrypt::GenerateKey()
{
	AutoSeededRandomPool rnd;
	byte key1[AES::DEFAULT_KEYLENGTH];
	rnd.GenerateBlock(key1, AES::DEFAULT_KEYLENGTH);

	// Generate a random IV
	byte iv1[AES::BLOCKSIZE];
	rnd.GenerateBlock(iv1, AES::BLOCKSIZE);

	SetKey(key1, iv1, 16);

	string aaa=ConstUnsignedCharTo16(key1,16);

	string bbb=ConstUnsignedCharTo16(iv1,16);

	return aaa+"|"+bbb;
}

void AESEncrypt::SetKey(byte * key1, byte * iv1, int length1)
{
	this->key = key1;
	this->iv = iv1;
	this->key_length = length1;
}

string AESEncrypt::Encrypt(const string &plainText)
{
	string cipher;
	CBC_Mode<AES>::Encryption aesEncryptor(key, key_length, iv);
	//不要delete  ，估计是自动管理的
	auto stringSink=new StringSink(cipher);
	auto  streamTransformationFilter=new StreamTransformationFilter(aesEncryptor,stringSink);
	StringSource(plainText, true,streamTransformationFilter);
	return cipher;
}


string AESEncrypt::Decrypt(const string & cipher)
{
	string recover;
	CBC_Mode<AES>::Decryption aesDecryptor(key, key_length, iv);
	//不要delete  ，估计是自动管理的
	auto stringSink=new StringSink(recover);
	auto streamTransformationFilter=new StreamTransformationFilter(aesDecryptor,stringSink);
	StringSource(cipher, true,streamTransformationFilter);
	return recover;
}

bool AESEncrypt::FileEncrypt(const string & inFilename)
{
	//约定加密的文件名字是 [原名字].MM
	string outFilename=inFilename+".MM";
	// check if the file 'inFilename' exists.
	if (access(inFilename.c_str(), 0) == -1)
	{
		cout << "The file " << inFilename << " is not exist! " << endl;
		return false;
	}

	// file exists, the encrypt the file
	CBC_Mode<AES>::Encryption aesEncryptor(key, key_length, iv);

	//不要delete  ，估计是自动管理的
	auto  fileSink=new FileSink(outFilename.c_str());

	auto  streamTransformationFilter=new StreamTransformationFilter(aesEncryptor,fileSink);

	FileSource(inFilename.c_str(), true,streamTransformationFilter);

	//删除原来的文件
	remove(inFilename.c_str());
	return true;
}

bool AESEncrypt::FileDecrypt(const string & decFilename)
{
	//输出的名字
	 string  recoverFilename =decFilename;
	 StringToReplace(recoverFilename,".MM","");

	// check if the file 'decFilename' exists!
	if (access(decFilename.c_str(), 0) == -1)
	{
		cout << "The file " << decFilename << " is not exist! " << endl;
		return false;
	}

	// exist , then decrypt the file
	CBC_Mode<AES>::Decryption aesDecryptor(key, key_length, iv);

	//不要delete  ，估计是自动管理的
	auto fileSink=new FileSink(recoverFilename.c_str());

	auto streamTransformationFilter=new StreamTransformationFilter(aesDecryptor,fileSink);

	FileSource(decFilename.c_str(), true,streamTransformationFilter);

	return true;
}