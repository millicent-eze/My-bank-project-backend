@Bean
public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {

    http
        .csrf(csrf -> csrf.disable())

        // ENABLE CORS
        .cors(cors -> {})

        .authorizeHttpRequests(
            auth -> auth

                // public APIs
                .requestMatchers(
                    "/api/user/login",
                    "/api/user/admin/register"
                ).permitAll()

                // ADMIN only
                .requestMatchers(
                    "/api/bank/register",
                    "/api/bank/fetch/all",
                    "/api/bank/fetch/user",
                    "/api/bank/account/fetch/all",
                    "/api/bank/transaction/all"
                ).hasAuthority(UserRole.ROLE_ADMIN.value())

                // BANK only
                .requestMatchers(
                    "/api/bank/account/add",
                    "/api/bank/account/fetch/bankwise",
                    "/api/bank/account/fetch/id",
                    "/api/bank/account/search",
                    "/api/bank/transaction/deposit",
                    "/api/bank/transaction/withdraw",
                    "/api/bank/transaction/customer/fetch",
                    "/api/bank/transaction/customer/fetch/timerange",
                    "/api/bank/transaction/all/customer/fetch/timerange",
                    "/api/bank/transaction/all/customer/fetch",
                    "/api/user/bank/customer/search"
                ).hasAuthority(UserRole.ROLE_BANK.value())

                // CUSTOMER only
                .requestMatchers(
                    "/api/bank/transaction/account/transfer",
                    "/api/bank/transaction/history/timerange"
                ).hasAuthority(UserRole.ROLE_CUSTOMER.value())

                // BANK + CUSTOMER + ADMIN
                .requestMatchers(
                    "/api/bank/account/fetch/user",
                    "/api/bank/transaction/history"
                ).hasAnyAuthority(
                    UserRole.ROLE_BANK.value(),
                    UserRole.ROLE_CUSTOMER.value(),
                    UserRole.ROLE_ADMIN.value()
                )

                // BANK + ADMIN
                .requestMatchers(
                    "/api/user/register",
                    "/api/bank/account/search/all"
                ).hasAnyAuthority(
                    UserRole.ROLE_BANK.value(),
                    UserRole.ROLE_ADMIN.value()
                )

                // BANK + ADMIN + CUSTOMER
                .requestMatchers(
                    "/api/bank/fetch/id",
                    "/api/bank/transaction/statement/download"
                ).hasAnyAuthority(
                    UserRole.ROLE_BANK.value(),
                    UserRole.ROLE_ADMIN.value(),
                    UserRole.ROLE_CUSTOMER.value()
                )

                .anyRequest()
                .authenticated()
        )

        .sessionManagement(
            session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS)
        );

    http.addFilterBefore(
        authFilter,
        UsernamePasswordAuthenticationFilter.class
    );

    return http.build();
}