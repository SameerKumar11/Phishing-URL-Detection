import pickle
import importlib.util

print('pycaret', importlib.util.find_spec('pycaret'))
print('sklearn', importlib.util.find_spec('sklearn'))
print('pandas', importlib.util.find_spec('pandas'))
print('whois', importlib.util.find_spec('whois'))
print('httpx', importlib.util.find_spec('httpx'))

with open('model/phishingdetection.pkl', 'rb') as f:
    model = pickle.load(f)
print(type(model))
print(getattr(model, 'classes_', None))
print(getattr(model, 'n_features_in_', None))
print(getattr(model, 'feature_names_in_', None))
print(hasattr(model, 'predict_proba'))
print(hasattr(model, 'predict'))
