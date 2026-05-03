package com.auth.backend.security.oauth2;



import org.springframework.security.oauth2.core.user.OAuth2User;
import java.util.Map;

/*
 * Each OAuth2 provider returns user data differently:
 * Google:   { "sub": "...", "email": "...", "picture": "..." }
 * GitHub:   { "id": 123,   "email": "...", "avatar_url": "..." }
 * Facebook: { "id": "...", "email": "...", "picture": { "data": { "url": "..." } } }
 *
 * This abstract class normalizes them into one interface.
 */
public abstract class OAuth2UserInfo {
    protected Map<String, Object> attributes;
    public OAuth2UserInfo(Map<String, Object> attributes) { this.attributes = attributes; }

    public abstract String getId();
    public abstract String getName();
    public abstract String getEmail();
    public abstract String getImageUrl();

    public static OAuth2UserInfo of(String registrationId, OAuth2User oAuth2User) {
        return switch (registrationId.toLowerCase()) {
            case "google"   -> new GoogleOAuth2UserInfo(oAuth2User.getAttributes());
            case "github"   -> new GithubOAuth2UserInfo(oAuth2User.getAttributes());
            case "facebook" -> new FacebookOAuth2UserInfo(oAuth2User.getAttributes());
            default -> throw new IllegalArgumentException("Unknown provider: " + registrationId);
        };
    }

    static class GoogleOAuth2UserInfo extends OAuth2UserInfo {
        public GoogleOAuth2UserInfo(Map<String, Object> attrs) { super(attrs); }
        @Override public String getId()       { return (String) attributes.get("sub"); }
        @Override public String getName()     { return (String) attributes.get("name"); }
        @Override public String getEmail()    { return (String) attributes.get("email"); }
        @Override public String getImageUrl() { return (String) attributes.get("picture"); }
    }

    static class GithubOAuth2UserInfo extends OAuth2UserInfo {
        public GithubOAuth2UserInfo(Map<String, Object> attrs) { super(attrs); }
        @Override public String getId()    { return String.valueOf(attributes.get("id")); }
        @Override public String getName()  {
            String name = (String) attributes.get("name");
            return name != null ? name : (String) attributes.get("login");
        }
        @Override public String getEmail()    { return (String) attributes.get("email"); }
        @Override public String getImageUrl() { return (String) attributes.get("avatar_url"); }
    }

    static class FacebookOAuth2UserInfo extends OAuth2UserInfo {
        public FacebookOAuth2UserInfo(Map<String, Object> attrs) { super(attrs); }
        @Override public String getId()    { return (String) attributes.get("id"); }
        @Override public String getName()  { return (String) attributes.get("name"); }
        @Override public String getEmail() { return (String) attributes.get("email"); }
        @Override @SuppressWarnings("unchecked")
        public String getImageUrl() {
            Object pic = attributes.get("picture");
            if (pic instanceof Map<?,?> m && m.get("data") instanceof Map<?,?> d)
                return (String) d.get("url");
            return null;
        }
    }
}