import pickle

def load_document(stream):
    return pickle.Unpickler(stream).load()  # target
