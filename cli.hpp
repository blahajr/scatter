#pragma once

#include <filesystem>
#include <string>

namespace patcher
{

    enum class Action
    {
        help,
        check,
        launch
    };

    struct Options
    {
        Action action = Action::help;
        std::filesystem::path target;
        bool dragDrop = false;
    };

    inline Options parseArguments(int argc, wchar_t **argv)
    {
        if (argc == 2 && std::wstring(argv[1]).rfind(L"--", 0) != 0)
            return {Action::launch, argv[1], true};

        if (argc == 3)
        {
            const std::wstring mode = argv[1];
            if (mode == L"--check")
                return {Action::check, argv[2], false};
            if (mode == L"--launch")
                return {Action::launch, argv[2], false};
        }

        return {};
    }

    inline std::wstring quoteArgument(const std::wstring &text)
    {
        std::wstring output = L"\"";
        size_t slashes = 0;
        for (wchar_t c : text)
        {
            if (c == L'\\')
            {
                ++slashes;
                continue;
            }
            output.append(c == L'\"' ? 2 * slashes + 1 : slashes, L'\\');
            output += c;
            slashes = 0;
        }
        output.append(2 * slashes, L'\\');
        output += L'\"';
        return output;
    }

} // namespace patcher
