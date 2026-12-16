
import pandas as pd

# Load dataset
df = pd.read_csv("data/bank_customers.csv")

print("========== DATA QUALITY REPORT ==========")

# 1. Check unique customer IDs
print("\n1. Unique Customer IDs:")
print(df["CustomerId"].nunique())

print("Duplicate Customer IDs:")
print(df["CustomerId"].duplicated().sum())

# 2. Check categorical values
print("\n2. Geography Categories:")
print(df["Geography"].value_counts())

print("\nGender Categories:")
print(df["Gender"].value_counts())

# 3. Check numerical ranges
print("\n3. Numerical Summary:")
print(df[[
    "CreditScore",
    "Age",
    "Tenure",
    "Balance",
    "NumOfProducts",
    "EstimatedSalary"
]].describe())

# 4. Check binary columns
print("\n4. Binary Column Values:")

for column in ["HasCrCard", "IsActiveMember", "Exited"]:
    print(column, ":", sorted(df[column].unique()))

# 5. Check target distribution
print("\n5. Customer Churn Distribution:")
print(df["Exited"].value_counts())

print("\nChurn Percentage:")
print((df["Exited"].value_counts(normalize=True) * 100).round(2))

# 6. Check Year values
print("\n6. Year Distribution:")
print(df["Year"].value_counts())
