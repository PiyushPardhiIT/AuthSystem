package com.auth.backend.security.oauth2;


import com.auth.backend.entity.User;
import com.auth.backend.repository.UserRepository;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.userinfo.*;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.user.*;
import org.springframework.stereotype.Service;
import java.util.*;

@Service
@RequiredArgsConstructor
@Slf4j
public class CustomOAuth2UserService extends DefaultOAuth2UserService {

    private final UserRepository userRepository;

    @Override
    public OAuth2User loadUser(OAuth2UserRequest request) throws OAuth2AuthenticationException {
        OAuth2User oAuth2User = super.loadUser(request);
        String registrationId = request.getClientRegistration().getRegistrationId();
        OAuth2UserInfo info = OAuth2UserInfo.of(registrationId, oAuth2User);

        if (info.getEmail() == null || info.getEmail().isBlank()) {
            throw new OAuth2AuthenticationException(new OAuth2Error("email_not_found"),
                    "Email not available from provider. Please make your email public.");
        }

        User.AuthProvider provider = User.AuthProvider.valueOf(registrationId.toUpperCase());
        User user = saveOrUpdate(info, provider);

        Map<String, Object> attrs = new HashMap<>(oAuth2User.getAttributes());
        attrs.put("userEmail", user.getEmail());

        String nameKey = switch (registrationId.toLowerCase()) {
            case "google" -> "sub";
            case "github", "facebook" -> "id";
            default -> "sub";
        };

        return new DefaultOAuth2User(
                List.of(new org.springframework.security.core.authority.SimpleGrantedAuthority(
                        "ROLE_" + user.getRole().name())),
                attrs, nameKey
        );
    }

    private User saveOrUpdate(OAuth2UserInfo info, User.AuthProvider provider) {
        return userRepository.findByProviderAndProviderId(provider, info.getId())
                .map(u -> { u.setName(info.getName()); u.setImageUrl(info.getImageUrl()); return userRepository.save(u); })
                .orElseGet(() -> userRepository.findByEmail(info.getEmail())
                        .map(u -> { u.setProvider(provider); u.setProviderId(info.getId());
                            u.setEmailVerified(true); return userRepository.save(u); })
                        .orElseGet(() -> userRepository.save(User.builder()
                                .email(info.getEmail().toLowerCase())
                                .name(info.getName()).imageUrl(info.getImageUrl())
                                .provider(provider).providerId(info.getId())
                                .emailVerified(true).role(User.Role.USER).enabled(true).build()))
                );
    }
}