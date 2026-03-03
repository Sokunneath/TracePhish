import streamlit as st
from PIL import Image
from phishing_detector import load_keywords_with_scores, analyze_email

@st.cache_data
def get_keyword_data(filepath="keywords.csv"):
    return load_keywords_with_scores(filepath)

def main():
    img = Image.open("TracePhish.png")
    st.set_page_config(page_title="TracePhish", page_icon=img, layout="centered")

    col1, col2 = st.columns([1, 3], vertical_alignment="center") 
    
    with col1:
        # 2. Tell the image to expand to fill its entire column!
        st.image(img, use_container_width=True) 
        
    with col2:
        st.title("TracePhish: Phishing Email Detector")
        
    st.markdown("Analyze email content for social engineering keywords and phishing patterns.")
    st.markdown("---")

    # Load data
    keywords_dict, warnings, critical_error = get_keyword_data()

    if critical_error:
        st.error(critical_error)
        st.stop()
        
    # NEW: Hide warnings in a clean, collapsed expander so they don't clutter the UI
# Log warnings to the terminal behind the scenes, keeping the UI clean
    if warnings:
        for warning in warnings:
            print(f"[SYSTEM LOG] {warning}")

    # Input area
    email_input = st.text_area(
        "Paste the suspicious email content here:", 
        height=200, 
        placeholder="e.g., 'URGENT: Your account is suspended. Click here to verify your details immediately.'"
    )

    # Clean, centered button
    col1, col2, col3 = st.columns([1, 1, 1])
    with col2:
        analyze_button = st.button("🔍 Analyze Email", use_container_width=True)

    if analyze_button:
        if not email_input.strip():
            st.warning("Please paste an email to analyze.")
        else:
            st.markdown("---")
            total_score, pos_matches, neg_matches, rules = analyze_email(email_input, keywords_dict)

            # Clean Threat Level Display
            if total_score >= 15:
                st.error(f"### 🚨 Threat Level: HIGH\n**Total Score: {total_score}**\n\nHighly likely to be a phishing attempt. Exercise extreme caution.")
            elif total_score >= 8:
                st.warning(f"### ⚠️ Threat Level: MODERATE\n**Total Score: {total_score}**\n\nSuspicious patterns detected. Verify the sender independently.")
            elif total_score > 0:
                st.info(f"### ℹ️ Threat Level: LOW\n**Total Score: {total_score}**\n\nMinor indicators found. Proceed with general email safety.")
            else:
                st.success(f"### ✅ Threat Level: MINIMAL\n**Total Score: {total_score}**\n\nNo significant phishing indicators found.")

            st.write("") # Spacer
# ... (Your existing score display code) ...
            
            st.write("") # Spacer
            
            # NEW: Dynamic Security Suggestions based on Threat Level
            st.subheader("🛡️ Recommended Actions")
            
            if total_score >= 15:
                st.error("""
                **🚨 CRITICAL ALERTS:**
                1. **Do not click any links** or download any attachments.
                2. **Do not reply** to the sender.
                3. **Report this email** to your IT department or email provider immediately.
                4. If it claims to be from a bank or service, log in by typing their website directly into your browser—never use the links provided.
                """)
            elif total_score >= 8:
                st.warning("""
                **⚠️ PROCEED WITH CAUTION:**
                1. **Verify the sender:** Check the actual email address, not just the display name.
                2. **Contact independently:** If it claims to be someone you know or a company you use, call them using a known, trusted phone number (not the one in the email).
                3. Hover over links (without clicking) to see if the URL looks suspicious.
                """)
            elif total_score > 0:
                st.info("""
                **ℹ️ GENERAL SAFETY TIPS:**
                1. While no major threats were detected, always remain skeptical of unexpected attachments or requests for sensitive info.
                2. Ensure your antivirus and browser are up to date.
                """)
            else:
                st.success("""
                **✅ SAFE HANDLING:**
                1. This email appears normal, but standard cybersecurity hygiene still applies.
                2. Never share your passwords or multifactor authentication (MFA) codes with anyone over email.
                """)
                
            st.write("") # Spacer

            # ... (Your existing Tabs code for Risk Factors/Trust Factors) ...
            # NEW: Use Tabs to keep the interface looking like a pro dashboard
            tab1, tab2, tab3 = st.tabs(["🔴 Risk Factors", "🟢 Trust Factors", "🛡️ Rule Triggers"])
            
            with tab1:
                if pos_matches:
                    for kw, s in sorted(pos_matches.items(), key=lambda x: x[1], reverse=True):
                        st.markdown(f"- **`{kw}`** (+{s})")
                else:
                    st.write("No malicious keywords detected.")
                    
            with tab2:
                if neg_matches:
                    for kw, s in sorted(neg_matches.items(), key=lambda x: x[1]):
                        st.markdown(f"- **`{kw}`** ({s})")
                else:
                    st.write("No trust-building keywords detected.")
                    
            with tab3:
                st.subheader("Contextual Rules Triggered:") # More descriptive subheader
                if rules:
                    for rule in rules:
                        # Use a bold markdown for rules to make them stand out
                        st.markdown(f"- **🛡️ {rule}**")
                else:
                    st.write("No specific contextual rules were triggered for this email.")


if __name__ == "__main__":
    main()