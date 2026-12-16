
import pandas as pd

df = pd.read_csv("data/bank_customers.csv")

# 1. Complete numerical summary
print("========== NUMERICAL PROFILE ==========")
print(df.describe().T.to_string())

# 2. Unique values in categorical columns
print("\n========== CATEGORY PROFILE ==========")

for column in ["Geography", "Gender"]:
    print(f"\n{column}:")
    print(df[column].value_counts().to_string())

# 3. Check unexpected values
print("\n========== VALIDATION CHECKS ==========")

checks = {
    "CreditScore outside 350-850":
        ~df["CreditScore"].between(350, 850),

    "Age below 18 or above 100":
        ~df["Age"].between(18, 100),

    "Tenure outside 0-10":
        ~df["Tenure"].between(0, 10),

    "Negative Balance":
        df["Balance"] < 0,

    "Negative Estimated Salary":
        df["EstimatedSalary"] < 0,

    "Invalid NumOfProducts":
        ~df["NumOfProducts"].between(1, 4)
}

for name, condition in checks.items():
    print(f"{name}: {condition.sum()}")

# 4. Balance distribution
print("\n========== BALANCE PROFILE ==========")
print("Zero balance customers:", (df["Balance"] == 0).sum())
print("Non-zero balance customers:", (df["Balance"] > 0).sum())

print("\nBalance percentiles:")
print(df["Balance"].quantile([0.25, 0.50, 0.75, 0.90]))
