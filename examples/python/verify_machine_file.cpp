#include "verify_machine_file.hpp"

#include <iostream>

int main() {
    return licenseseat_example::verify_machine_file(std::cin) ? 0 : 1;
}
