print("NEW TRAIN MODEL IS RUNNING")

import pandas as pd
import pickle

print("Imports Done")

from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline
from sklearn.metrics import accuracy_score

print("Loading Dataset...")

df = pd.read_csv("dataset/phishing_site_urls.csv")
# Train on only 10,000 samples first
df = df.sample(n=10000, random_state=42)

print("Dataset Loaded")
print("Number of rows:", len(df))
X = df["URL"]
y = df["Label"].map({"bad":1,"good":0})

print("Splitting Dataset")

X_train, X_test, y_train, y_test = train_test_split(
    X,
    y,
    test_size=0.2,
    random_state=42
)

print("Creating Model")

from sklearn.linear_model import LogisticRegression

model = Pipeline([
    ("tfidf", TfidfVectorizer(analyzer="char", ngram_range=(3, 5))),
    ("clf", LogisticRegression(max_iter=1000))
])

print("Training Started...")

model.fit(X_train, y_train)

print("Training Finished")

pred = model.predict(X_test)

acc = accuracy_score(y_test, pred)

print("Accuracy:", acc)

with open("model/phishing_model.pkl","wb") as f:
    pickle.dump(model,f)

print("Model Saved")