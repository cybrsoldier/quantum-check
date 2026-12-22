int RSA_generate_key_ex(void*,int,void*,void*); const void*EVP_aes_256_gcm(void); const void*EVP_md5(void); void*EC_KEY_new_by_curve_name(int);
int main(){ RSA_generate_key_ex(0,2048,0,0); EVP_aes_256_gcm(); EVP_md5(); EC_KEY_new_by_curve_name(415); return 0; }
