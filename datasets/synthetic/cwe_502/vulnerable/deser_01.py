import pickle


def decode_profile(payload: bytes):
    return pickle.loads(payload)
