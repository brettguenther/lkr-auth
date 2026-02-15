import sys
import logging
import os

# Add the src directory to sys.path to simulate installation
sys.path.append(os.path.abspath("src"))

from lkr_auth import get_auth, LkrAuthConfig

# Configure logging to see output
logging.basicConfig(level=logging.INFO)

def main():
    print("Testing lkr-auth package...")
    
    # Configuration
    config = LkrAuthConfig(
        oauth_client_id="lkr-cli",
        oauth_redirect_uri="http://localhost:8000/callback",
    )
    
    # Initialize Auth
    try:
        auth = get_auth(config)
        print("Successfully initialized auth object")
        
        # Test listing instances
        instances = auth.list_auth()
        print(f"Found {len(instances)} instances:")
        for name, url, current, prod in instances:
            print(f"- {name} ({url}) {'[CURRENT]' if current else ''}")
            
        current_instance = auth.get_current_instance()
        if current_instance:
            print(f"Current instance: {current_instance}")
            
            # Try to get SDK (might fail if token expired and we can't refresh without CLI interaction/callback)
            try:
                sdk = auth.get_current_sdk(prompt_refresh_invalid_token=False)
                me = sdk.me()
                print(f"Authenticated as: {me.first_name} {me.last_name}")
            except Exception as e:
                print(f"Could not get SDK (expected if token expired): {e}")
        else:
            print("No current instance selected")
            
    except Exception as e:
        print(f"Error: {e}")
        import traceback
        traceback.print_exc()

if __name__ == "__main__":
    main()
