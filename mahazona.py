import os
import subprocess
import json
import readline
import argparse
from pathlib import Path
from typing import List, Dict, Any, Optional

# --- Configuration ---
# Whitelist of safe commands to prevent arbitrary command execution.
WHITELISTED_COMMANDS = [
    "nmap",
    "ping",
    "traceroute",
    "masscan",
    "whois",
    "dig",
    "curl",
    "echo", # Added for mock API fallback
]

# Configuration file path for storing the API key
CONFIG_DIR = Path.home() / ".config" / "mahazona"
API_KEY_FILE = CONFIG_DIR / "api_key.json"
GEMINI_API_KEY = None # Global variable to hold the key

# --- API Key Management ---

def save_api_key(api_key: str):
    """
    Saves the Gemini API key to a configuration file.

    Args:
        api_key: The API key string to save.
    """
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(API_KEY_FILE, "w") as f:
            json.dump({"gemini_api_key": api_key}, f)
        print(f"\x1b[32mAPI key saved successfully to {API_KEY_FILE}\x1b[0m")
    except Exception as e:
        print(f"\x1b[91mError: Could not save API key. {e}\x1b[0m")

def load_api_key() -> Optional[str]:
    """
    Loads the Gemini API key from the configuration file.

    Returns:
        The API key string if found, otherwise None.
    """
    if not API_KEY_FILE.exists():
        return None
    try:
        with open(API_KEY_FILE, "r") as f:
            data = json.load(f)
            return data.get("gemini_api_key")
    except (json.JSONDecodeError, IOError) as e:
        print(f"\x1b[91mWarning: Could not read API key file. {e}\x1b[0m")
        return None

def initialize_api_key():
    """
    Initializes the Gemini API key, loading from file or environment variable.
    Exits if no key is found.
    """
    global GEMINI_API_KEY
    key = load_api_key()
    if key:
        GEMINI_API_KEY = key
        return

    key = os.environ.get("GEMINI_API_KEY")
    if key:
        GEMINI_API_KEY = key
        return

    print("\x1b[91mError: Gemini API key not found.\x1b[0m")
    print("Please set it using the -f flag:")
    print("  \x1b[32mmahazona -f YOUR_API_KEY_HERE\x1b[0m")
    print("Alternatively, set the GEMINI_API_KEY environment variable.")
    exit(1)


# --- Gemini API Interaction ---

def call_gemini(prompt: str) -> Dict[str, Any]:
    """
    Sends a request to the Gemini API and returns the structured JSON response.
    This function is a placeholder for the actual API call.
    """
    # This is where you would integrate the 'google-generativeai' library.
    # Ensure you have it installed: pip install google-generativeai
    #
    # import google.generativeai as genai
    #
    # if not GEMINI_API_KEY:
    #     raise ValueError("Gemini API Key is not initialized.")
    #
    # genai.configure(api_key=GEMINI_API_KEY)
    # model = genai.GenerativeModel('gemini-pro')
    # response = model.generate_content(prompt)
    # try:
    #     json_text = response.text.strip().replace("```json", "").replace("```", "")
    #     return json.loads(json_text)
    # except (json.JSONDecodeError, AttributeError) as e:
    #     print(f"\n[!] Error parsing Gemini response: {e}")
    #     return {}

    # --- Mock Response for Demonstration ---
    print(f"\n[DEBUG] Sending prompt to Gemini: {prompt[:100]}...")
    if "scan ip 192.168.1.10" in prompt.lower():
        return {
          "suggested_command": ["nmap", "-sV", "-T4", "192.168.1.10"],
          "explanation": "This command performs a service version detection scan (-sV) with aggressive timing (-T4) on the target IP.",
          "next_steps": [
            "Run a full port scan on the target.",
            "Perform a vulnerability scan using Nmap scripts.",
            "Check for common web vulnerabilities if port 80/443 is open."
          ]
        }
    elif "STDOUT" in prompt:
         return {
            "analysis": "The scan reveals that SSH (port 22) and HTTP (port 80) are open. The web server is identified as Apache httpd 2.4.52.",
            "next_options": [
                "Enumerate web directories using gobuster.",
                "Check SSH for weak credentials or known vulnerabilities.",
                "Perform a full vulnerability scan with Nikto on the web server."
            ]
        }
    else:
        return {
            "suggested_command": ["echo", "Gemini could not determine a command."],
            "explanation": "The AI could not process the request. Please rephrase your query.",
            "next_steps": []
        }
    # --- End Mock Response ---

# --- Command Execution ---

def is_command_whitelisted(command: List[str]) -> bool:
    """Checks if the command is in the whitelist."""
    if not command:
        return False
    return command[0] in WHITELISTED_COMMANDS

def execute_command(command: List[str]) -> str:
    """Safely executes a whitelisted command."""
    if not is_command_whitelisted(command):
        return f"Error: The command '{command[0]}' is not on the whitelist. Execution aborted."
    try:
        print("\n\x1b[33mRunning command...\x1b[0m")
        process = subprocess.run(command, capture_output=True, text=True, check=False)
        stdout = process.stdout
        stderr = process.stderr
        output = "=== STDOUT ===\n"
        output += stdout if stdout else "No standard output.\n"
        output += "\n=== STDERR ===\n"
        output += stderr if stderr else "No standard error.\n"
        return output
    except FileNotFoundError:
        return f"Error: Command '{command[0]}' not found. Is it installed and in your PATH?"
    except Exception as e:
        return f"An unexpected error occurred: {e}"

# --- User Interface ---

def display_suggestion(suggestion: Dict[str, Any]):
    """Prints the command suggestion and explanation."""
    command_str = " ".join(suggestion.get("suggested_command", []))
    explanation = suggestion.get("explanation", "No explanation provided.")
    print("\n\x1b[1m\x1b[36mAssistant suggests command:\x1b[0m")
    print(f"\x1b[32m{command_str}\x1b[0m")
    print("\n\x1b[1m\x1b[36mExplanation:\x1b[0m")
    print(f"{explanation}")

def display_analysis(analysis_result: Dict[str, Any]):
    """Prints the analysis of command output and next steps."""
    analysis = analysis_result.get("analysis", "No analysis provided.")
    next_options = analysis_result.get("next_options", [])
    print("\n\x1b[1m\x1b[36mAssistant Analysis:\x1b[0m")
    print(analysis)
    if next_options:
        print("\n\x1b[1m\x1b[36mNext steps:\x1b[0m")
        for i, option in enumerate(next_options, 1):
            print(f"{i}. {option}")

# --- Main Application Logic ---

def main_loop():
    """The main interactive loop for the Mahazona AI Assistant."""
    print("\n\x1b[1m\x1b[95mWelcome to the Mahazona AI Assistant!\x1b[0m")
    print("Type your task in natural language (e.g., 'Scan IP 192.168.1.10 for open ports').")
    print("Type 'exit' or 'quit' to end the session.")
    last_prompt = ""
    while True:
        try:
            if not last_prompt:
                user_input = input("\n> ").strip()
                if user_input.lower() in ["exit", "quit"]: break
                if not user_input: continue
                prompt_to_gemini = (
                    "You are a helpful cybersecurity assistant for Kali Linux. "
                    "Based on the user's request, suggest a single, safe command-line tool to run. "
                    "Your response MUST be a JSON object with three keys: "
                    "'suggested_command' (a list of strings), "
                    "'explanation' (a brief description), and "
                    "'next_steps' (a list of three potential follow-up actions).\n\n"
                    f"User Request: {user_input}"
                )
            else:
                prompt_to_gemini = last_prompt
                last_prompt = ""
            
            suggestion = call_gemini(prompt_to_gemini)
            if not suggestion.get("suggested_command"):
                print("\n[!] Assistant could not generate a command. Please try a different query.")
                continue

            display_suggestion(suggestion)
            command_to_run = suggestion["suggested_command"]

            if not is_command_whitelisted(command_to_run):
                print(f"\n\x1b[91m[!] SECURITY WARNING: The suggested command '{command_to_run[0]}' is NOT in the whitelist.\x1b[0m")
                continue

            confirm = input("\nRun this command? (y/n): ").lower().strip()
            if confirm == 'y':
                command_output = execute_command(command_to_run)
                print(command_output)
                analysis_prompt = (
                    "You are a cybersecurity expert. Analyze the following command output. "
                    "Provide a concise summary and suggest three numbered next steps. "
                    "Your response MUST be a JSON object with two keys: "
                    "'analysis' (your summary) and "
                    "'next_options' (a list of three suggestions).\n\n"
                    f"Command Executed: {' '.join(command_to_run)}\n"
                    f"Output:\n{command_output}"
                )
                analysis_result = call_gemini(analysis_prompt)
                display_analysis(analysis_result)
                
                next_options = analysis_result.get("next_options", [])
                if next_options:
                    choice = input("\nSelect option (1/2/3, or press Enter for a new command): ").strip()
                    try:
                        choice_index = int(choice) - 1
                        if 0 <= choice_index < len(next_options):
                            last_prompt = (
                                "You are a helpful cybersecurity assistant for Kali Linux. "
                                "The user wants to perform: '{next_options[choice_index]}'. "
                                "Suggest a single, safe command-line tool to run. "
                                "Respond with a JSON object containing 'suggested_command', 'explanation', and 'next_steps'."
                            )
                            continue
                    except (ValueError, IndexError):
                        pass
            else:
                print("Command execution cancelled.")
        except KeyboardInterrupt:
            print("\nExiting assistant. Goodbye!")
            break
        except Exception as e:
            print(f"\n\x1b[91mAn unexpected error occurred: {e}\x1b[0m")
            continue

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Mahazona AI Assistant for Kali Linux.")
    parser.add_argument("-f", "--file_key", type=str, help="Save your Gemini API key to the configuration file.")
    
    args = parser.parse_args()
    
    if args.file_key:
        save_api_key(args.file_key)
    else:
        initialize_api_key()
        main_loop()

