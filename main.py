from analyzer import analyze_url


def print_banner():
    print("=" * 50)
    print("         URL ANALYZER")
    print("=" * 50)


def print_report(result):

    print("\n" + "=" * 50)
    print("ANALYSIS REPORT")
    print("=" * 50)

    print(f"Risk Score   : {result['score']}/100")
    print(f"Threat Level : {result['level']}")

    print("\nReasons:")

    for reason in result["reasons"]:
        print(f"  • {reason}")

    print("\nRecommendation:")
    print(result["recommendation"])

    print("=" * 50)


def main():

    print_banner()

    while True:

        print("\n1. Analyze URL")
        print("2. Exit")

        choice = input("\nEnter your choice: ")

        if choice == "1":

            url = input("\nEnter URL: ")

            result = analyze_url(url)

            print_report(result)

        elif choice == "2":

            print("\nThank you")

            break

        else:

            print("\nInvalid choice. Try again.")


if __name__ == "__main__":
    main()