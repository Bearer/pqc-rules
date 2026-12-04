import rsa


def new_pair():
    # bearer:expected python_pqc_key_generation
    public_key, private_key = rsa.newkeys(2048)
    return public_key, private_key
