from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.common.keys import Keys
import time

# Set up the Chrome WebDriver
driver = webdriver.Chrome()

try:
    # Navigate to Google
    driver.get("https://www.google.com")
    
   
    # Wait for results to load
    time.sleep(999)
    
    # Print the title of the page
    print("Page title:", driver.title)
    
finally:
    # Close the browser
    driver.quit()